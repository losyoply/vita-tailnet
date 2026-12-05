#ifndef VT_SETTLE_MAIL_H
#define VT_SETTLE_MAIL_H
#include "../4b408/sleep_cancel.h"
/* Called by the sole producer after leaving the active worker loop. The
 * normal service rejects new work for a different wake generation. A
 * read-only RM_LIVE response belongs to the old event, not the new one. */
enum { SM_READY, SM_WAIT, SM_REJECT, SM_CANCELLED, SM_DISCARDED };
static inline unsigned sm_settle(RouteMail *m,uint32_t old,uint32_t wake,
                                 uint64_t owner,unsigned index,int service_busy){
 if(!sc_event(old,wake)||(wake&3u)!=2u||!owner||!index)return SM_REJECT;
 unsigned state=rm_state(m);
 if(service_busy||state==RM_BUSY)return SM_WAIT;
 if(state==RM_IDLE)return SM_READY;
 if((state!=RM_POSTED&&state!=RM_DONE)||m->op!=RM_LIVE||m->owner!=owner)return SM_REJECT;
 if(state==RM_POSTED)return sc_cancel(m,old,wake)?SM_CANCELLED:SM_WAIT;
 /* A completed error or mismatched route is evidence of a real fault.
  * Preserve it. Discard only an exact successful stale observation. */
 if(m->rc||m->idx!=index)return SM_REJECT;
 unsigned expected=RM_DONE;
 return __atomic_compare_exchange_n(&m->state,&expected,RM_IDLE,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)?SM_DISCARDED:SM_WAIT;
}
enum { SB_EVENT=1,SB_PHASE=2,SB_STOP=4,SB_COMMAND=8,SB_PIN=16,SB_RETIRING=32,
       SB_READY=64,SB_INTERFACE=128,SB_LIVE=256,SB_RETIRE=512,SB_BUSY=1024 };
#define SB_WAITABLE (SB_READY|SB_LIVE|SB_BUSY)
static inline int sm_waitable(unsigned mask){return mask&&!(mask&~SB_WAITABLE);}
#endif
