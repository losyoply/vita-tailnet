#ifndef VT_WAKE_RENDEZVOUS_H
#define VT_WAKE_RENDEZVOUS_H
#include <stdint.h>
#include <errno.h>
/* No recovery authority: this is only the child-side rendezvous with
 * the paused kernel owner. An unissued lease is not a failed lease. */
enum { WRV_WAIT,WRV_TAKE,WRV_REBASE,WRV_FAIL };
static inline unsigned wrv_decide(int expected,int current,int rc,int stop,int expired){
 if(stop||expired)return WRV_FAIL;
 if(current==-EAGAIN)return WRV_WAIT;
 if(current<0)return WRV_FAIL;
 if(current!=expected)return current>expected?WRV_REBASE:WRV_FAIL;
 if(!rc)return WRV_TAKE;
 return rc==EAGAIN||rc==-EAGAIN?WRV_WAIT:WRV_FAIL;
}
#endif
