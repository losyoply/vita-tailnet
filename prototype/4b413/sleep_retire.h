#ifndef VT_SLEEP_RETIRE_H
#define VT_SLEEP_RETIRE_H
#include <stdint.h>
#include "wake_relink.h"
/* A clean observed system event is distinct from a route/heartbeat failure.
 * Never infer it from elapsed time, a transport error, or a user stop. */
static inline int sr_candidate(uint32_t initial,uint32_t observed,int bound,int draining,int pinned,int manual,int clean,int mail_idle){
 return observed>initial&&(observed&3u)!=3u&&bound&&!draining&&pinned&&!manual&&clean&&mail_idle;
}
static inline int sr_retired(int candidate,uint32_t observed,uint32_t final,unsigned link,int quiet,int restored,int retained,int gate_drained,int mail_idle,int clean,int manual,int tx_attempted,int tx_fault){
 return candidate&&(final&3u)==2u&&(observed>>2)==(final>>2)&&
  (link==WL_HEALTHY||link==WL_SENT||link==WL_ALREADY_DOWN)&&quiet&&restored&&retained&&gate_drained&&mail_idle&&clean&&!manual&&!tx_attempted&&!tx_fault;
}
#endif
