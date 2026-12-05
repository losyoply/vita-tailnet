#ifndef VT_SLEEP_ADMISSION_H
#define VT_SLEEP_ADMISSION_H
#include <stdint.h>
#include "../4b3f8/event_latch.h"
/* Readiness enables inspection/retirement only. An active transport
 * must still match its original generation. No renewal of a live lease. */
enum { SA_WAIT, SA_SAME, SA_RETIRE };
static inline unsigned sa_access(uint32_t event,uint32_t ready,uint32_t owner){
 if(event==0)return owner==0?SA_SAME:SA_WAIT;
 if((event&3u)!=EL_WAKE||ready!=event)return SA_WAIT;
 return owner==event?SA_SAME:SA_RETIRE;
}
static inline int sa_can_inspect(uint32_t event,uint32_t ready){
 return event==0||((event&3u)==EL_WAKE&&event==ready);
}
#endif
