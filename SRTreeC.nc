#include "SimpleRoutingTree.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <gmp.h>
#include <openssl/hmac.h>

#ifdef PRINTFDBG_MODE
	#include "printf.h"
#endif

//We set a number of max children per parent node so the code can run safely without overflow
#define MAX_CHILDREN 64
//We set a number of max nodes for the entire network
#define MAX_NODES 64


module SRTreeC
{
	uses interface Boot;
	uses interface SplitControl as RadioControl;
	//Added the random number generator interface
	uses interface Random;
	uses interface ParameterInit<uint16_t> as SeedInit;
	uses interface Packet as RoutingPacket;
	uses interface AMSend as RoutingAMSend;
	uses interface AMPacket as RoutingAMPacket;

	uses interface AMSend as MyMSG_AMSend;
	uses interface AMPacket as MyMSG_AMPacket;
	uses interface Packet as MyMSG_Packet;

	uses interface Timer<TMilli> as RoutingMsgTimer;
	uses interface Timer<TMilli> as EpochTimer;  //Periodic timer TAG data aggregation epochs

	uses interface Receive as RoutingReceive;
	uses interface Receive as MyMSG_Receive; //Receiver interface import for new message
	
	uses interface PacketQueue as RoutingSendQueue;
	uses interface PacketQueue as RoutingReceiveQueue;

	//Setting up new packet queues that are First in first out logic
	uses interface PacketQueue as MyMSGSendQueue;
	uses interface PacketQueue as MyMSGReceiveQueue;
}
implementation
{
	uint16_t  roundCounter = 0;

	//TAG parameters and local parameters for measurements
	uint8_t currentQueryType = 0;
	uint8_t currentEpochDuration = 0;
	uint8_t currentMeasurement = 0;
	uint8_t previousMeasurement = 0;
	uint8_t localMeasurement = 0;

	uint16_t currentEpoch = 0;

	// Prime number for encryption
	mpz_t primeP;
	bool isPrimeInit = FALSE;

	// Child aggregation tables (stores latest encrypted packet per direct child)
	uint16_t childrenIDs[MAX_CHILDREN];
	uint8_t childrenCipher[MAX_CHILDREN][32];
	bool childReported[MAX_CHILDREN];
	uint8_t lastChild = 0;

	bool isFirstEpoch = TRUE; //a bool to know if its the first epoch so we can initiliaze the random values

	//Buffer to save the pkt of new message before sending it
	message_t radioMyMSGSendPkt;
	message_t radioRoutingSendPkt;
	
	message_t serialPkt;
	//message_t serialRecPkt;
	
	bool RoutingSendBusy=FALSE;

	//A flag to know if a message is being transmitted
	bool MySendBusy=FALSE;

	
	uint8_t curdepth;
	int16_t parentID;
	
	task void sendRoutingTask();
	task void receiveRoutingTask();

	//One dequeues and transmits the needed data to the parent and the other stores the incoming data
	task void sendMyMSGTask();
	task void receiveMyTask();

	//Initialize prime if not already initialized
	void initPrime() {
		if (!isPrimeInit) {
			mpz_t base;
			mpz_init(base);
			mpz_init(primeP);
			mpz_ui_pow_ui(base, 2, 255);
			mpz_nextprime(primeP, base);
			mpz_clear(base);
			isPrimeInit = TRUE;
		}
	}

	// Derive shared epoch master key: K_t = HMAC-SHA256(MasterKey, epoch) mod p
	void computeEpochMasterKey(uint16_t epoch, mpz_t outKt) {
		char master_key[32];
		unsigned char hash[32];
		unsigned int hash_len = 32;

		memset(master_key, 0, sizeof(master_key));
		memset(hash, 0, sizeof(hash));
		sprintf(master_key, "Master key for SIES");

		HMAC(EVP_sha256(), master_key, sizeof(master_key),
		     (uint8_t *)&epoch, sizeof(epoch),
		     hash, &hash_len);

		mpz_import(outKt, 32, -1, 1, -1, 0, hash);
		mpz_mod(outKt, outKt, primeP);
		if (mpz_cmp_ui(outKt, 0) == 0) {
			mpz_set_ui(outKt, 1); // K_t must be non-zero to have an inverse mod p
		}
	}

	// Derive node epoch key k_{i,t} and 20-byte secret share SS_{i,t}
	void computeNodeKeys(uint16_t nodeid, uint16_t epoch, mpz_t outKit, mpz_t outSS) {
		char local_key[32];
		unsigned char local_epoch_key[32];
		unsigned char secret_share[20];
		unsigned int key_len = 32;
		unsigned int ss_len = 20;

		memset(local_key, 0, sizeof(local_key));
		memset(local_epoch_key, 0, sizeof(local_epoch_key));
		memset(secret_share, 0, sizeof(secret_share));

		sprintf(local_key, "Local key for node %u", nodeid);

		// k_{i,t} = HMAC-SHA256(k_i, epoch)
		HMAC(EVP_sha256(), local_key, sizeof(local_key),
		     (uint8_t *)&epoch, sizeof(epoch),
		     local_epoch_key, &key_len);

		// SS_{i,t} = HMAC-SHA1(k_{i,t}, epoch)
		HMAC(EVP_sha1(), local_epoch_key, sizeof(local_epoch_key),
		     (uint8_t *)&epoch, sizeof(epoch),
		     secret_share, &ss_len);

		mpz_import(outKit, 32, -1, 1, -1, 0, local_epoch_key);
		mpz_mod(outKit, outKit, primeP);

		mpz_import(outSS, 20, -1, 1, -1, 0, secret_share);
	}

	//New find child that initilizes the new values
	int8_t findChildId(uint16_t id) {
		int8_t i;
		for (i = 0; i < lastChild; i++) {
			if (childrenIDs[i] == id) {
				return i;
			}
		}
		if (lastChild == MAX_CHILDREN) {
			return -1;
		}
		childrenIDs[lastChild] = id;
		memset(childrenCipher[lastChild], 0, 32);
		childReported[lastChild] = FALSE;
		return lastChild++;
	}
	
	
	void setRoutingSendBusy(bool state)
	{
		atomic{
		RoutingSendBusy=state;
		}
	}

	//Updates the busy flag for myMsg
	void setMySendBusy(bool state)
	{
		MySendBusy=state;
    }


	event void Boot.booted()
	{
		//Create the delay as the seed so we get a random seed
		sim_time_t delay = sim_time() % 1024;
		//Initialize the prime on boot
		initPrime();

		/////// arxikopoiisi radio kai serial
		call RadioControl.start();
		
		setRoutingSendBusy(FALSE);
		roundCounter =0;

		currentEpoch = 0;

		dbg("Boot", "random seed = %d\n", delay);
        		call SeedInit.init(delay);
		
		if(TOS_NODE_ID==0)
		{
			curdepth=0;
			parentID=0;
			//The root randomly selects epoch duration randomly at the start from 30s and 100s
			currentEpochDuration = ((call Random.rand16() % 8) +3)*10;
			dbg("Boot", "epoch duration = %d\n", currentEpochDuration);
			//The root randomly selects the query type from 1 to 4
			currentQueryType = (call Random.rand16() % 3) +1; //3 diaforetika eidh mhnymatwn
			dbg("Boot", "message type = %d\n", currentQueryType);
			dbg("Boot", "curdepth = %d  ,  parentID= %d \n", curdepth , parentID);
		}
		else
		{
			curdepth=-1;
			parentID=-1;
			dbg("Boot", "curdepth = %d  ,  parentID= %d \n", curdepth , parentID);
		}
	}
	
	event void RadioControl.startDone(error_t err)
	{
		if (err == SUCCESS)
		{
			dbg("Radio" , "Radio initialized successfully!!!\n");
			if (TOS_NODE_ID==0)
			{
				call RoutingMsgTimer.startOneShot(TIMER_FAST_PERIOD);
			}
		}
		else
		{
			dbg("Radio" , "Radio initialization failed! Retrying...\n");
			call RadioControl.start();
		}
	}
	
	event void RadioControl.stopDone(error_t err)
	{ 
		dbg("Radio", "Radio stopped!\n");
	}

	
	event void RoutingMsgTimer.fired()
	{
		message_t tmp;
		error_t enqueueDone;
		RoutingMsg* mrpkt;
		uint32_t startAt;

		dbg("SRTreeC", "RoutingMsgTimer fired! radioBusy = %s \n",(RoutingSendBusy)?"True":"False");

		if (TOS_NODE_ID==0)
		{
			roundCounter+=1;
			
			dbg("SRTreeC", "\n ##################################### \n");
			dbg("SRTreeC", "#######   ROUND   %u    ############## \n", roundCounter);
			dbg("SRTreeC", "#####################################\n");
			startAt = (uint32_t)((sim_time()*1024) / sim_ticks_per_sec());
			call EpochTimer.startPeriodicAt(startAt,(uint32_t)currentEpochDuration*1024);
		}
		
		if(call RoutingSendQueue.full())
		{
			return;
		}
		
		
		mrpkt = (RoutingMsg*) (call RoutingPacket.getPayload(&tmp, sizeof(RoutingMsg)));
		if(mrpkt==NULL)
		{
			dbg("SRTreeC","RoutingMsgTimer.fired(): No valid payload... \n");
			return;
		}
		//Here we also added that the routing packet should contain the query type and the epoch duration
		atomic{
		mrpkt->senderID=TOS_NODE_ID;
		mrpkt->depth = curdepth;
		mrpkt->queryType = currentQueryType;
		mrpkt->epochDuration = currentEpochDuration;
		}
		dbg("SRTreeC" , "Sending RoutingMsg... \n");

		call RoutingAMPacket.setDestination(&tmp, AM_BROADCAST_ADDR);
		call RoutingPacket.setPayloadLength(&tmp, sizeof(RoutingMsg));
		
		enqueueDone=call RoutingSendQueue.enqueue(tmp);
		
		if( enqueueDone==SUCCESS)
		{
			if (call RoutingSendQueue.size()==1)
			{
				dbg("SRTreeC", "SendTask() posted!!\n");

				post sendRoutingTask();
			}
			
			dbg("SRTreeC","RoutingMsg enqueued successfully in SendingQueue!!!\n");

		}
		else
		{
			dbg("SRTreeC","RoutingMsg failed to be enqueued in SendingQueue!!!");
		}		
	}
	//Event that handles how the epochtimer works
	//CHANGED IN PART 2
	event void EpochTimer.fired()
	{
		//Initializing the variables we need to use for the timer events
		error_t enqueueDone;
		uint8_t minVal, maxVal;

		message_t tmp;
		//We removed the different kinds of messages and added the secure msg
		Secure_My_MSG* spkt;

		uint8_t i;
		uint16_t id;

		currentEpoch++;

		//Check if this node is the root
		if(TOS_NODE_ID == 0){
			//Create the variables used to calculate and decrypt the message
			mpz_t totalC, childC, Kt, invKt, kit, ss, sumK, expectedSS, M, recoveredSS;
			unsigned long total_sum = 0, total_count = 0, total_sum_sq = 0;
			float avg, var;
			bool anyReported = FALSE;

			//Initialize all the mpz_t variables
			mpz_init_set_ui(totalC, 0);
			mpz_init(childC);
			mpz_init(Kt);
			mpz_init(invKt);
			mpz_init(kit);
			mpz_init(ss);
			mpz_init_set_ui(sumK, 0);
			mpz_init_set_ui(expectedSS, 0);
			mpz_init(M);
			mpz_init(recoveredSS);

			//For each child that reported this epoch, sum its ciphertext into the running total
			for (i = 0; i < lastChild; i++) {
				if (childReported[i]) {
					//converts the array value of the cipher into an mpz_t integer so we can do calculations on it
					mpz_import(childC, 32, -1, 1, -1, 0, childrenCipher[i]);
					mpz_add(totalC, totalC, childC);
					mpz_mod(totalC, totalC, primeP);
					anyReported = TRUE;
					childReported[i] = FALSE; // Reset for next epoch
				}
			}
			
			//Check if no children reported
			if (!anyReported) {
				dbg("Project", "Epoch %u: No children reported!\n", currentEpoch);
			} else {
				//Compute K_t, and sum(k_it)/sum(ss_it) over every ACTUAL source ID in this run's topology (1..NUM_SOURCES-1),
				//exactly as the paper's querier sums shares for all N registered sources, unconditionally. NUM_SOURCES
				//must match the topology file this run loads, not the assignment's generic MAX_NODES buffer bound - a
				//mismatch here makes every epoch fail verification, since shares would be computed for IDs that never sent anything.
				//A genuinely missing/dropped source (ID < NUM_SOURCES) still correctly surfaces as a failure below, per the paper's Discussion.
				computeEpochMasterKey(currentEpoch, Kt);
				for(id = 1; id < NUM_SOURCES; id++){
					//Compute the node keys
					computeNodeKeys(id, currentEpoch, kit, ss);
					//sum all the other values
					mpz_add(sumK, sumK, kit);
					mpz_mod(sumK, sumK, primeP);
					mpz_add(expectedSS, expectedSS, ss);
				}

				//Decrypt the message
				//M = ((totalC - sumK) * K_t^{-1}) mod p 
				mpz_sub(M, totalC, sumK);
				mpz_mod(M, M, primeP);
				mpz_invert(invKt, Kt, primeP);
				mpz_mul(M, M, invKt);
				mpz_mod(M, M, primeP);

				//Verify the integrity of the sender
				//the lower 21bytes must equal sum(ss_it)
				mpz_tdiv_r_2exp(recoveredSS, M, 168);
				if (mpz_cmp(recoveredSS, expectedSS) != 0) {
					dbg("Project", "Epoch %u: INTEGRITY CHECK FAILED!\n", currentEpoch);
				} else {
					// Shift right 21bytes to access the data since we confirmed the integrity
					mpz_tdiv_q_2exp(M, M, 168);

					switch (currentQueryType) {
						case 1: // SECURE SUM
							total_sum = mpz_get_ui(M);
							dbg("Project", "Epoch %u [VERIFIED]: Secure Total_Sum = %lu\n",
							    currentEpoch, total_sum);
							break;

						case 2: // SECURE AVG
							//When we calculate the average we save the count in 1 Byte
							//After the shift right we did that 1 byte is at the LSB side and as such we grab it
							total_count = mpz_get_ui(M) & 0xFF;
							//Shift right after we grab the count
							mpz_tdiv_q_2exp(M, M, 8);
							//Grab the Sum 10Bytes
							total_sum = mpz_get_ui(M);

							//Check to avoid division with 0
							if (total_count > 0) {
								//Perform the division and print the result
								avg = (float)total_sum / (float)total_count;
								dbg("Project", "Epoch %u [VERIFIED]: Secure Total_Average = %f (sum=%lu, count=%lu)\n",
								    currentEpoch, avg, total_sum, total_count);
							}
							break;

						case 3: // SECURE VARIANCE
							//Count is once again the last byte after the shift right
							total_count = mpz_get_ui(M) & 0xFF;
							//We shift right again to remove it from M
							mpz_tdiv_q_2exp(M, M, 8);
							//We grab the total_sum whhich is the next 2 bytes from the right
							total_sum = mpz_get_ui(M) & 0xFFFF;
							//Finally we shift right for 2 bytes
							mpz_tdiv_q_2exp(M, M, 16);
							//And we grab the final 8 bytes of the message which contain the sum squared
							total_sum_sq = mpz_get_ui(M);

							//We perform a check to avoid division with 0
							if (total_count > 0) {
								//Perform calculations and print the result
								avg = (float)total_sum / (float)total_count;
								var = ((float)total_sum_sq / (float)total_count) - (avg * avg);
								dbg("Project", "Epoch %u [VERIFIED]: Secure Total_Variance = %f (sum=%lu, sumSq=%lu, count=%lu)\n",
								    currentEpoch, var, total_sum, total_sum_sq, total_count);
							}
							break;

						default:
							dbg("Project", "Epoch %u: Unknown query type %u\n", currentEpoch, currentQueryType);
							break;
					}
				}
			}	
			//Clear all the variables we used before and return since its the root node
			mpz_clear(totalC);
			mpz_clear(childC);
			mpz_clear(Kt);
			mpz_clear(invKt);
			mpz_clear(kit);
			mpz_clear(ss);
			mpz_clear(sumK);
			mpz_clear(expectedSS);
			mpz_clear(M);
			mpz_clear(recoveredSS);
			return;
		}

		if (call MyMSGSendQueue.full() ){
			return;
		}

		//Generate measurement (1-100, with +/-25% drift after first epoch)
		if (isFirstEpoch) {
			currentMeasurement = (call Random.rand16() % 100) + 1;
			isFirstEpoch = FALSE;
		} else {
			minVal = currentMeasurement - (currentMeasurement * 0.25);
			maxVal = currentMeasurement + (currentMeasurement * 0.25);
			if (minVal < 1){
				minVal = 1;
			} 
			if (maxVal > 100)
			{
				maxVal = 100;
			} 
			currentMeasurement = minVal + (call Random.rand16() % (maxVal - minVal + 1));
		}

		//dbg("Project", "Node %u (parent %d, depth %u): meas=%u\n", TOS_NODE_ID, parentID, curdepth, currentMeasurement);
		//Open brackets to enable variable declarations after the beginning of a function
		{
			//Declare and initialize the variables needed for encryption purposes
			mpz_t m, field, Kt, kit, ss, myC, childC;
			uint8_t exportBuf[32];

			mpz_init(m);
			mpz_init(field);
			mpz_init(Kt);
			mpz_init(kit);
			mpz_init(ss);
			mpz_init(myC);
			mpz_init(childC);

			//Compute the needed keys of the epoch to be able to encrypt the message
			computeEpochMasterKey(currentEpoch, Kt);
			computeNodeKeys(TOS_NODE_ID, currentEpoch, kit, ss);

			//We set the lower 20 bytes to the SS 
			mpz_set(m, ss);

			//switch between the query types
			switch (currentQueryType) {
				case 1: // SECURE SUM
					mpz_set_ui(field, currentMeasurement);
					//Move the current measurement to the first 11 Bytes from the left
					mpz_mul_2exp(field, field, 168);
					
					//Then add them to have the encrypted message where the first 11 bytes is the total_sum
					//the next 1 byte is the carry guard and the final 20 bytes is the ss
					mpz_add(m, m, field);
					break;

				case 2: // SECURE AVG
					//Set the count = 1
					mpz_set_ui(field, 1);

					//rotate left until we reach the 168th position of the 255 bit message
					mpz_mul_2exp(field, field, 168);
					//add the count to the message
					mpz_add(m, m, field);

					//Do the same as in secure sum for the current measurement but now on the first 10 bytes since 1 byte is for the count in this case
					mpz_set_ui(field, currentMeasurement);
					mpz_mul_2exp(field, field, 176);
					mpz_add(m, m, field);
					break;

				case 3: // SECURE VARIANCE
					//Save the count again at bit 168 until 175
					mpz_set_ui(field, 1);
					mpz_mul_2exp(field, field, 168);
					mpz_add(m, m, field);

					//Save the current measurement on bits 176 until 191 
					mpz_set_ui(field, currentMeasurement);
					mpz_mul_2exp(field, field, 176);
					mpz_add(m, m, field);

					//Calculate the sum squared and save it on bits 192 until 255 first 8 bytes from the left
					mpz_set_ui(field, (unsigned long)currentMeasurement * (unsigned long)currentMeasurement);
					mpz_mul_2exp(field, field, 192);
					mpz_add(m, m, field);
					break;

				default:
					mpz_clear(m);
					mpz_clear(field);
					mpz_clear(Kt);
					mpz_clear(kit);
					mpz_clear(ss);
					mpz_clear(myC);
					mpz_clear(childC);
					return;
			}
			//Perform the encryption using the epoch keys
			mpz_mul(myC, Kt, m);
			mpz_add(myC, myC, kit);
			mpz_mod(myC, myC, primeP);

			//Add the ciphers from all children that reported this epoch
			for (i = 0; i < lastChild; i++) {
				if (childReported[i]) {
					//Grab the children info from the array
					mpz_import(childC, 32, -1, 1, -1, 0, childrenCipher[i]);
					mpz_add(myC, myC, childC);
					mpz_mod(myC, myC, primeP);
					childReported[i] = FALSE; // Reset for next epoch
				}
			}

			//Initialize the exportBuf array
			memset(exportBuf, 0, 32);

			//Export the mpz_t value into the array
			mpz_export(exportBuf, NULL, -1, 1, -1, 0, myC);

			//Create the secure mesage packet
			spkt = (Secure_My_MSG*)(call MyMSG_Packet.getPayload(&tmp, sizeof(Secure_My_MSG)));
			
			//If it was successfully created then set its values as calculated above
			if (spkt != NULL) {
				atomic {
					memcpy((void*)spkt->m_it, exportBuf, 32);
				}
				call MyMSG_AMPacket.setDestination(&tmp, parentID);
				call MyMSG_Packet.setPayloadLength(&tmp, sizeof(Secure_My_MSG));

				enqueueDone = call MyMSGSendQueue.enqueue(tmp);
				if (enqueueDone == SUCCESS && call MyMSGSendQueue.size() == 1) {
					post sendMyMSGTask();
				}
			}
			mpz_clear(m);
			mpz_clear(field);
			mpz_clear(Kt);
			mpz_clear(kit);
			mpz_clear(ss);
			mpz_clear(myC);
			mpz_clear(childC);
		}
	}
	
	event void RoutingAMSend.sendDone(message_t * msg , error_t err)
	{
		dbg("SRTreeC", "A Routing package sent... %s \n",(err==SUCCESS)?"True":"False");
		
		dbg("SRTreeC" , "Package sent %s \n", (err==SUCCESS)?"True":"False");

		setRoutingSendBusy(FALSE);
		
		if(!(call RoutingSendQueue.empty()))
		{
			post sendRoutingTask();
		}
	}

	//A event that signals when a transmission is completed.
	event void MyMSG_AMSend.sendDone(message_t* msg, error_t err)
	{
		//It is completed so it is not longer busy
		setMySendBusy(FALSE);
		dbg("SRTreeC", "MyMSG package sent status: %s\n", (err == SUCCESS) ? "SUCCESS" : "FAIL");

		if (!call MyMSGSendQueue.empty())
		{
			post sendMyMSGTask();
		}
	}
	
	
	event message_t* RoutingReceive.receive( message_t * msg , void * payload, uint8_t len)
	{
		error_t enqueueDone;
		message_t tmp;
		uint16_t msource;
		
		msource =call RoutingAMPacket.source(msg);
		
		dbg("SRTreeC", "### RoutingReceive.receive() start ##### \n");
		dbg("SRTreeC", "Something received!!!  from %u  %u \n",((RoutingMsg*) payload)->senderID ,  msource);
		
		atomic{
		memcpy(&tmp,msg,sizeof(message_t));
		}
		enqueueDone=call RoutingReceiveQueue.enqueue(tmp);
		if(enqueueDone == SUCCESS)
		{
			post receiveRoutingTask();
		}
		else
		{
			dbg("SRTreeC","RoutingMsg enqueue failed!!! \n");	
		}
		
		//call Leds.led1Off();
		
		dbg("SRTreeC", "### RoutingReceive.receive() end ##### \n");
		return msg;
	}
	
	//Event that receives the child data packets and processes them
	event message_t* MyMSG_Receive.receive(message_t* msg, void* payload, uint8_t len)
	{
		error_t enqueueDone;
		message_t tmp;

		dbg("SRTreeC", "### MyMSG_Receive.receive() start ##### len=%u\n", len);

		atomic {
			memcpy(&tmp, msg, sizeof(message_t));
		}

		enqueueDone = call MyMSGReceiveQueue.enqueue(tmp);

		if (enqueueDone == SUCCESS)
		{
			post receiveMyTask();
		}
		else
		{
			dbg("SRTreeC", "MyMSGReceiveQueue enqueue failed!\n");
		}

		return msg;
	}
	
	////////////// Tasks implementations //////////////////////////////
	
	
	task void sendRoutingTask()
	{
		//uint8_t skip;
		uint8_t mlen;
		uint16_t mdest;
		error_t sendDone;
		//message_t radioRoutingSendPkt;
	
		if (call RoutingSendQueue.empty())
		{
			dbg("SRTreeC","sendRoutingTask(): Q is empty!\n");
			return;
		}
		
		
		if(RoutingSendBusy)
		{
			dbg("SRTreeC","sendRoutingTask(): RoutingSendBusy= TRUE!!!\n");
			return;
		}
		
		radioRoutingSendPkt = call RoutingSendQueue.dequeue();
		
		mlen= call RoutingPacket.payloadLength(&radioRoutingSendPkt);
		mdest=call RoutingAMPacket.destination(&radioRoutingSendPkt);
		if(mlen!=sizeof(RoutingMsg))
		{
			dbg("SRTreeC","\t\tsendRoutingTask(): Unknown message!!!\n");
			return;
		}
		sendDone=call RoutingAMSend.send(mdest,&radioRoutingSendPkt,mlen);
		
		if ( sendDone== SUCCESS)
		{
			dbg("SRTreeC","sendRoutingTask(): Send returned success!!!\n");
			setRoutingSendBusy(TRUE);
		}
		else
		{
			dbg("SRTreeC","send failed!!!\n");
		}
	}

	//This task receives the incoming data and puts them in the local arrays
	//CHANGED FOR PART 2 
	task void receiveMyTask()
	{
		//Initialize the variables for the task receive task
		message_t radioDataRecPkt;
		uint8_t len;
		uint16_t sourceID;
		int8_t childIdx;
		Secure_My_MSG* msg;

		if (call MyMSGReceiveQueue.empty())
		{
			return;
		}

		radioDataRecPkt = call MyMSGReceiveQueue.dequeue();
		sourceID = call MyMSG_AMPacket.source(&radioDataRecPkt);
		len = call MyMSG_Packet.payloadLength(&radioDataRecPkt);

		if (len != sizeof(Secure_My_MSG))
		{
			dbg("Project", "receiveMyTask(): Unexpected payload length.");
			return;
		}

		msg = (Secure_My_MSG*)(call MyMSG_Packet.getPayload(&radioDataRecPkt, len));
		if(msg==NULL){
			return;
		}


		childIdx = findChildId(sourceID);
		if (childIdx < 0)
		{
			dbg("SRTreeC", "receiveMyTask(): Child table full or invalid ID for sender %u\n", sourceID);
			return;
		}

		//We swap the switch case we had before since the msg is standard size now
		//Instead we just pass the entire payload inside our local variable arrays
		memcpy(childrenCipher[childIdx], (const void*)msg->m_it, 32);
		childReported[childIdx] = TRUE;

		dbg("SRTreeC", "receiveMyTask(): Updated child slot %d (node %u) for len=%u\n", childIdx, sourceID, len);
	}

	//It dequeues the packet from the queue and sends it to the parent if the flag is false
	task void sendMyMSGTask()
	{
    	uint8_t mlen;
    	uint16_t mdest;
    	error_t sendDone;

		if (call MyMSGSendQueue.empty())
		{
			return;
		}

		if (MySendBusy)
		{
			return;
		}

		radioMyMSGSendPkt = call MyMSGSendQueue.dequeue();
		mlen = call MyMSG_Packet.payloadLength(&radioMyMSGSendPkt);
		mdest = call MyMSG_AMPacket.destination(&radioMyMSGSendPkt);

		sendDone = call MyMSG_AMSend.send(mdest, &radioMyMSGSendPkt, mlen);
		if (sendDone == SUCCESS)
		{
			setMySendBusy(TRUE);
			dbg("SRTreeC", "sendMyMSGTask(): Send returned success (dest=%u, len=%u)\n", mdest, mlen);
		}
		else
		{
			dbg("SRTreeC", "sendMyMSGTask(): Send failed.\n");
		}
	}



	////////////////////////////////////////////////////////////////////
	//*****************************************************************/
	///////////////////////////////////////////////////////////////////
	/**
	 * dequeues a message and processes it
	 */
	


	task void receiveRoutingTask()
	{
		message_t tmp;
		uint8_t len;
		message_t radioRoutingRecPkt;
		uint32_t startAt;
		
		radioRoutingRecPkt= call RoutingReceiveQueue.dequeue();
		
		len= call RoutingPacket.payloadLength(&radioRoutingRecPkt);
		
		dbg("SRTreeC","ReceiveRoutingTask(): len=%u \n",len);
				
		if(len == sizeof(RoutingMsg))
		{
			RoutingMsg * mpkt = (RoutingMsg*) (call RoutingPacket.getPayload(&radioRoutingRecPkt,len));
			
			dbg("SRTreeC" , "receiveRoutingTask(): senderID= %d , depth= %d , query=%u, epoch=%u\n", mpkt->senderID , mpkt->depth, mpkt->queryType, mpkt->epochDuration);

			if ( (parentID < 0) || (parentID >= 65535) )
			{
				// First time joining the tree: set parent, depth, query, and epoch
				parentID = call RoutingAMPacket.source(&radioRoutingRecPkt);
				curdepth = mpkt->depth + 1;
				currentQueryType = mpkt->queryType;         // Set once upon joining
				currentEpochDuration = mpkt->epochDuration;
				startAt = (uint32_t)((sim_time()*1024) / sim_ticks_per_sec());
				call EpochTimer.startPeriodicAt(startAt-(uint32_t)curdepth*1024 + (call Random.rand16() %100), (uint32_t)currentEpochDuration*1024);
				call RoutingMsgTimer.startOneShot(TIMER_FAST_PERIOD);
			}
		}
		else
		{
			dbg("SRTreeC","receiveRoutingTask():Empty message!!! \n");
			return;
		}
		
	}


////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////
////////////////////////////////////////////////////////////////////////	
	
	 
	
	
}
