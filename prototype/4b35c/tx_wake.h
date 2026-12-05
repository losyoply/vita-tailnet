#ifndef VT_TX_WAKE_H
#define VT_TX_WAKE_H
#include <stdint.h>
/* Worker-only state. The driver callback supplies an atomic monotonic
 * generation; the worker never clears the producer's notification.
 * Keep a wake pending through backpressure, nonempty dequeue and a
 * notification arriving during the empty check. This is only a TX
 * observation, NOT a firmware RX barrier or permission to reattach. */
typedef struct {uint32_t seen,started;unsigned pending,inflight,fault;} TxWake;
enum {TW_WAIT=0,TW_PULL=1,TW_FAIL=-1};
static inline void tw_start(TxWake *w,uint32_t kicks){*w=(TxWake){.seen=kicks,.pending=1};}
static inline int tw_begin(TxWake *w,uint32_t kicks){
 if(w->fault||w->inflight||kicks<w->seen){w->fault=1;return TW_FAIL;}
 if(!w->pending&&kicks==w->seen)return TW_WAIT;
 w->started=kicks;w->inflight=1;return TW_PULL;
}
static inline int tw_end(TxWake *w,uint32_t kicks,int rc){
 if(w->fault||!w->inflight||kicks<w->started||rc<0||rc>1){w->fault=1;return TW_FAIL;}
 w->seen=w->started;w->inflight=0;w->pending=rc!=0||kicks!=w->started;return TW_WAIT;
}
static inline int tw_observed_empty(const TxWake *w,uint32_t kicks){return !w->fault&&!w->pending&&!w->inflight&&w->seen==kicks;}
#endif
