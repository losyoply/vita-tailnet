#ifndef VT_SAME_OWNER_H
#define VT_SAME_OWNER_H
#include <stdint.h>
/* Under existing kernel start lock. One grant per independently retired
 * epoch, bound to the original launch ticket/process/main thread. No
 * permission to reuse an old audit, skip cleanup, or wrap epoch numbers. */
enum { SO_MAX_EPOCH=32767u };
typedef struct {unsigned ticket,epoch,pid,tid,used,armed,cancelled;} SameOwner;
static inline void so_reset(SameOwner *s){*s=(SameOwner){0};}
static inline int so_identity(const SameOwner *s,unsigned ticket,unsigned pid,unsigned tid){
 return ticket&&pid&&tid&&s->ticket==ticket&&s->pid==pid&&s->tid==tid;
}
static inline int so_match(const SameOwner *s,unsigned ticket,unsigned epoch,unsigned pid,unsigned tid){
 return !s->cancelled&&s->armed&&epoch&&s->epoch==epoch&&so_identity(s,ticket,pid,tid);
}
static inline int so_arm(SameOwner *s,unsigned ticket,unsigned epoch,unsigned pid,unsigned tid,int clean,int cancelled,int untouched){
 if(s->armed||s->cancelled||!ticket||!epoch||epoch>=SO_MAX_EPOCH-1u||!pid||!tid||!clean||cancelled||!untouched)return 0;
 if(s->ticket&&(!so_identity(s,ticket,pid,tid)||!s->used||epoch!=s->epoch+1u))return 0;
 s->ticket=ticket;s->epoch=epoch;s->pid=pid;s->tid=tid;s->armed=1;return 1;
}
static inline void so_cancel(SameOwner *s){s->armed=0;s->cancelled=1;}
static inline int so_consume(SameOwner *s,unsigned ticket,unsigned epoch,unsigned pid,unsigned tid,int clean,int cancelled,int exported){
 if(!so_match(s,ticket,epoch,pid,tid)||!clean||cancelled||!exported||s->used>=SO_MAX_EPOCH)return 0;
 s->armed=0;s->used++;return 1;
}
#endif
