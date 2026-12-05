#include <stdint.h>
#include <errno.h>
extern int vt41RouteService(void *,uint32_t);
/* Main-thread only, initialized process context. Private static scratch,
 * never a network-supplied pointer. Invoke between carrier/application
 * steps while worker is live, and while waiting on startup/restore. */
int vr_user_poll(void){static uint8_t reply[1024] __attribute__((aligned(64)));int rc=vt41RouteService(reply,sizeof reply);return rc==EAGAIN?0:rc;}
