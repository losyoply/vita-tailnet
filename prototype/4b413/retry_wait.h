#ifndef VT_RETRY_WAIT_H
#define VT_RETRY_WAIT_H
#include <stdint.h>
/* Only after independently restored, joined, exported native epoch
 * and exact-owner continuation permit. There is no live transport or
 * native worker in this wait. No wall deadline for an offline device.
 * Epoch/owner/cancellation remain authoritative; never rearm here. */
enum { RW_WAIT,RW_READY,RW_CANCEL,RW_TIMEOUT };
typedef struct {uint64_t begin,last;unsigned consecutive;} RetryWait;
static inline int rw_step(RetryWait *w,uint64_t now,int same_retired_epoch,int stop,int net_ready){
 if(!same_retired_epoch||stop||now<w->last||now<w->begin)return RW_CANCEL;
 if(now-w->last<500000u)return RW_WAIT;
 /* A suspension/long scheduling gap breaks consecutive readiness. */
 if(now-w->last>1500000u)w->consecutive=0;
 w->last=now;
 if(!net_ready){w->consecutive=0;return RW_WAIT;}
 if(++w->consecutive>=3)return RW_READY;
 return RW_WAIT;
}
#endif
