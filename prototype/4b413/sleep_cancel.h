#ifndef VT_SLEEP_CANCEL_H
#define VT_SLEEP_CANCEL_H
#include "../4b315/mail.h"
/* Only the producer may cancel an unclaimed READ after a real new power
 * event. CAS arbitrates with consumer claim; never reset BUSY or DEAD. */
static inline int sc_event(uint32_t old,uint32_t event){return event>old&&((event&3u)==1u||(event&3u)==2u);}
static inline int sc_cancel(RouteMail *m,uint32_t old,uint32_t event){
 if(!sc_event(old,event)||rm_state(m)!=RM_POSTED||m->op!=RM_LIVE)return 0;
 unsigned expected=RM_POSTED;
 return __atomic_compare_exchange_n(&m->state,&expected,RM_IDLE,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
}
/* The only tolerated fault is the exact cancelled read, never failed
 * query, route verification, pin, or mailbox reply. */
static inline int sc_clean(uint32_t cancel,uint32_t event,unsigned proof,unsigned scope,unsigned mail_fault,unsigned query,unsigned route,unsigned guard){
 return !mail_fault&&!query&&!route&&!guard&&((!proof&&!scope)||
  (cancel&&sc_event(0,cancel)&&(cancel>>2)==(event>>2)&&proof==0x30u&&scope==2));
}
#endif
