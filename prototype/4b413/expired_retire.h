#ifndef VT_EXPIRED_RETIRE_H
#define VT_EXPIRED_RETIRE_H
#include "retire_mail.h"
#include "proof_time.h"
/* A completed but expired live sample is NEVER valid for data I/O.
 * It may only select a separate retirement path; no stale route reuse. */
static inline int er_candidate(int bound,int draining,int pinned,int rc,
 unsigned scope_fault,unsigned reason,unsigned age,
 unsigned proof_fault,unsigned mail_fault,unsigned query_fault,
 unsigned route_fault,unsigned guard_fault,const RetireMail *m){
 return bound&&!draining&&pinned&&rc==ESTALE&&scope_fault==3&&
  reason==PT_EXPIRED&&age>FR_MAX&&age!=UINT32_MAX&&
  !proof_fault&&!mail_fault&&!query_fault&&!route_fault&&!guard_fault&&rt_drained(m);
}
static inline int er_retired(int candidate,int quiet,int restored,int gate_drained,
 int resident,int tx_attempted,int tx_fault,int query_fault,int route_fault,
 const RetireMail *m){
 return candidate&&quiet&&restored&&gate_drained&&resident&&!tx_attempted&&
  !tx_fault&&!query_fault&&!route_fault&&rt_drained(m);
}
#endif
