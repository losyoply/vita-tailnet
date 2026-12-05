#ifndef VT_SUPERVISOR66_H
#define VT_SUPERVISOR66_H
#include "probe.h"
/* Two independently observed events. No inherited data-session authority.
 * A fresh session is admitted only after a committed native wake and
 * independently newer Shell readiness. A cancellation never admits IO. */
typedef struct {uint32_t native_epoch;int shell_epoch;unsigned session,parked;} BG66;
static inline int bg66_park(BG66 *s,unsigned completed,int sockets_closed){
 if(!s||s->parked||s->session>=3||!sockets_closed||completed!=6*s->session)return 0;
 s->parked=1;return 1;
}
static inline int bg66_ready(const BG66 *s,uint32_t native,int shell,int stop){
 return s&&s->parked&&!stop&&np_real_wake(s->native_epoch,native)&&shell>s->shell_epoch&&(shell&3)==2;
}
static inline int bg66_commit(BG66 *s,uint32_t native,int shell,int stop,int proof,int fresh){
 if(!bg66_ready(s,native,shell,stop)||!proof||!fresh)return 0;
 s->native_epoch=native;s->shell_epoch=shell;s->session++;s->parked=0;return 1;
}
static inline int bg66_io(const BG66 *s,uint32_t native,int shell,unsigned session,int stop){
 return s&&!s->parked&&!stop&&s->session==session&&s->native_epoch==native&&s->shell_epoch==shell;
}
#endif
