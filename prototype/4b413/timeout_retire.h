#ifndef VT_TIMEOUT_RETIRE_H
#define VT_TIMEOUT_RETIRE_H
#include "retire_mail.h"
/* A failed live scope read is NOT authority to reuse a driver. Recognize
 * only the exact timeout class, then require independent retirement proof.
 * errno constants must be evaluated for the target ABI, not the host. */
static inline int tr_candidate(int bound,int draining,int pinned,int worker_rc,
 unsigned proof_fault,unsigned mail_fault,unsigned scope_fault,
 unsigned query_fault,unsigned route_fault,unsigned guard_fault,
 const RetireMail *m){
 return bound&&!draining&&pinned&&(worker_rc==ESTALE||worker_rc==EIO)&&
  proof_fault==0x30u&&mail_fault==((RM_LIVE<<16)|(unsigned)ETIMEDOUT)&&
  scope_fault==2&&!query_fault&&!route_fault&&!guard_fault&&
  rm_state(&m->live)==RM_DEAD&&rm_state(&m->retire)==RM_IDLE;
}
static inline int tr_retired(int candidate,int quiet,int restored,int gate_drained,
 int resident,int tx_attempted,int tx_fault,int query_fault,int route_fault,
 const RetireMail *m){
 return candidate&&quiet&&restored&&gate_drained&&resident&&!tx_attempted&&
  !tx_fault&&!query_fault&&!route_fault&&rm_state(&m->live)==RM_DEAD&&
  rm_state(&m->retire)==RM_IDLE;
}
/* Called only AFTER complete worker join and independent reusable proof. */
static inline int tr_mail_rearm(const RetireMail *m,int timeout_retired){
 return rm_state(&m->retire)==RM_IDLE&&
  (rm_state(&m->live)==RM_IDLE||(timeout_retired&&rm_state(&m->live)==RM_DEAD));
}
#endif
