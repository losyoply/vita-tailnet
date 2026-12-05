#ifndef VT_QUIET_WAIT_H
#define VT_QUIET_WAIT_H
#include <stdint.h>
/* Only a fully quiescent, explicitly retired, still-pinned owner with
 * no live proof/mailbox fault is eligible for extended restoration wait.
 * No authority to transmit, rearm, mutate routes, or clear quarantine. */
enum { QW_NORMAL_MS=12000, QW_OFFLINE_MS=600000 };
static inline unsigned qw_budget(int abort_seen,int quiet,int pin_valid,int mail_idle,int proof_clean){
 return abort_seen&&quiet&&pin_valid&&mail_idle&&proof_clean?QW_OFFLINE_MS:QW_NORMAL_MS;
}
static inline int qw_wait(uint64_t start,uint64_t now,unsigned budget,int owner_valid,int restore_requested){
 return owner_valid&&!restore_requested&&now>=start&&now-start<budget;
}
#endif
