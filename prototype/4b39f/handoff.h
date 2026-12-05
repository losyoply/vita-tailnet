#ifndef VT_BG_HANDOFF_H
#define VT_BG_HANDOFF_H
#include <stdint.h>
#include <errno.h>
/* Serialized by the trusted kernel start lock. One reservation owns the
 * control connection from picker through child exit. No timer-based reset.
 * Platform adapter must independently verify/pin caller identity. */
enum { LH_IDLE,LH_PICKER,LH_READY,LH_CHILD,LH_UNCERTAIN };
typedef struct { unsigned state,ticket,pid,tid; } LaunchHandoff;
static inline int lh_reserve(LaunchHandoff *h,unsigned pid,unsigned tid,int idle){
 if(!idle||h->state!=LH_IDLE)return -EBUSY;
 if(!pid||!tid||h->ticket>=0x7fffffffu)return -EINVAL;
 h->ticket++;h->pid=pid;h->tid=tid;h->state=LH_PICKER;return (int)h->ticket;
}
static inline int lh_match(const LaunchHandoff *h,unsigned ticket,unsigned pid,unsigned tid){return ticket&&h->ticket==ticket&&h->pid==pid&&h->tid==tid;}
static inline int lh_picker_done(LaunchHandoff *h,unsigned ticket,unsigned pid,unsigned tid,int connect){
 if(h->state!=LH_PICKER||!lh_match(h,ticket,pid,tid))return EACCES;
 h->state=connect?LH_READY:LH_IDLE;h->pid=h->tid=0;return 0;
}
static inline int lh_claim(LaunchHandoff *h,unsigned pid,unsigned tid){
 if(h->state!=LH_READY||!pid||!tid)return -EACCES;
 h->pid=pid;h->tid=tid;h->state=LH_CHILD;return (int)h->ticket;
}
static inline int lh_finish(LaunchHandoff *h,unsigned ticket,unsigned pid,unsigned tid,int clean){
 if(h->state!=LH_CHILD||!lh_match(h,ticket,pid,tid))return EACCES;
 h->state=clean?LH_IDLE:LH_UNCERTAIN;h->pid=h->tid=0;return clean?0:ESTALE;
}
#endif
