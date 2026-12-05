#ifndef VT_OFFLINE_RETIRE_H
#define VT_OFFLINE_RETIRE_H
#include "retire_mail.h"
/* The actual hardware audit recorded an unsuccessful default-route
 * request send. Do not infer that any route is absent from that error.
 * This classification permits waiting for independent restoration only,
 * not driver reuse or acceptance of a failed route read. */
static inline int of_candidate(int bound,int draining,int pinned,int rc,
 unsigned scope,unsigned proof,unsigned mail,unsigned query,unsigned route,
 unsigned guard,int raw,const RetireMail *m){
 return bound&&!draining&&pinned&&(rc==ESTALE||rc==EIO)&&
 scope==2&&proof==0x30u&&mail==((RM_LIVE<<16)|(unsigned)ESTALE)&&
 query==3&&route==1&&(guard==0||guard==4)&&raw==-3&&rt_drained(m);
}
/* Delivery of a failed read to the worker is successful IPC, not
 * successful route validation. Invalid scratch/pin and late replies
 * never pass this gate. */
static inline int of_delivered(unsigned op,int rc,int valid,int reply_ok,
 unsigned query,unsigned route,int raw){
 return op==RM_LIVE&&rc==ESTALE&&valid&&reply_ok&&query==3&&route==1&&raw==-3;
}
#endif
