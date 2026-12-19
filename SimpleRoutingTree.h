#ifndef SIMPLEROUTINGTREE_H
#define SIMPLEROUTINGTREE_H


//Actual number of nodes in THIS run's topology (root + sensors), e.g. 8 for topology.txt.
//Must match whatever topology file mySimulation.py loads for this run - the paper's querier
//is set up in advance knowing the real set of registered sources, it never discovers it.
//MAX_NODES below stays at 64 only as the assignment's buffer-sizing upper bound.
#ifndef NUM_SOURCES
#define NUM_SOURCES 64
#endif

enum{
	//Created new channel ID to seperate the new message type
	AM_MYMSG=13,
	SENDER_QUEUE_SIZE=5,
	RECEIVER_QUEUE_SIZE=16,
	AM_SIMPLEROUTINGTREEMSG=22,
	AM_ROUTINGMSG=22,
	AM_NOTIFYPARENTMSG=12,
	SEND_CHECK_MILLIS=70000,
	TIMER_PERIOD_MILLI=150000,
	TIMER_FAST_PERIOD=200,
	TIMER_LEDS_MILLI=1000,
};
/*uint16_t AM_ROUTINGMSG=AM_SIMPLEROUTINGTREEMSG;
uint16_t AM_NOTIFYPARENTMSG=AM_SIMPLEROUTINGTREEMSG;
*/

//Added 2 variables in RoutingMsg for the query logic and the time of the epoch
typedef nx_struct RoutingMsg
{
	nx_uint16_t senderID;		
	nx_uint8_t depth;
	nx_uint8_t queryType;      // 1 for sum, 2 for avg, 3 for variance
    nx_uint8_t epochDuration;  // We take the time in seconds and then we convert it inside the node into miliseconds to do calculations
} RoutingMsg;

//Added new message packet: the 32-byte PSR ciphertext, exactly matching the paper's message format (Fig. 2).
//No separate node-identity field: the root assumes all NUM_SOURCES-1 sources contribute every epoch,
//the same way the querier in the paper sums shares for all N registered sources unconditionally.
typedef nx_struct Secure_My_MSG
{
	nx_uint8_t m_it[32];
}Secure_My_MSG;
#endif