#ifndef VT_PROOF_TIME_H
#define VT_PROOF_TIME_H
#include "../4b31b/fresh.h"
/* The mailbox wait precedes actual route sampling. The sample starts
 * immediately before the first route read in the authenticated service
 * syscall, not when the worker queues its request. Never accept a sample
 * predating that request, a future clock, a wrong index or an expired read. */
enum {PT_OK=0,PT_IDENTITY=1,PT_INDEX=2,PT_CLOCK=3,PT_EXPIRED=4};
static inline int pt_check(unsigned index,unsigned expected,uint64_t posted,uint64_t sampled,uint64_t now,int pinned){
 if(!pinned)return PT_IDENTITY;
 if(!index||(expected&&index!=expected))return PT_INDEX;
 if(sampled<posted||now<sampled)return PT_CLOCK;
 if(now-sampled>FR_MAX)return PT_EXPIRED;
 return PT_OK;
}
#endif
