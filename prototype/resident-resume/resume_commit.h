#ifndef VT_RESUME_COMMIT_H
#define VT_RESUME_COMMIT_H
#include <stdint.h>
/* One serialized wake transaction. Only the worker publishes READY or
 * opens payload; the owner can acknowledge a completed transport or fail. */
enum { RC_IDLE,RC_READY,RC_CLAIMED,RC_ACK,RC_COMMITTED,RC_FAILED };
enum { RC_TAKE=1,RC_CHECK,RC_ACCEPT,RC_ABORT,RC_STATUS };
static inline int rc_move(uint32_t *p,uint32_t from,uint32_t to){
 if(!((from==RC_IDLE&&to==RC_READY)||(from==RC_READY&&(to==RC_CLAIMED||to==RC_FAILED))||(from==RC_CLAIMED&&(to==RC_ACK||to==RC_FAILED))||(from==RC_ACK&&(to==RC_COMMITTED||to==RC_FAILED))))return 0;
 return __atomic_compare_exchange_n(p,&from,to,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
}
static inline int rc_live(uint32_t wake,uint32_t current,int owner,int ready,int timeout){return wake&&wake==current&&(wake&3u)==2u&&owner&&ready&&!timeout;}
#endif
