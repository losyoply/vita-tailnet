#ifndef VT_RECONNECT_H
#define VT_RECONNECT_H
#include "../4b354/session.h"
#include "../4b35a/worker_join.h"
#include "../4b35e/epoch_gate.h"
#include "resident_boundary.h"
/* Serialized by the authenticated app's main thread. Recycle only
 * after independently joined worker and complete retirement evidence.
 * Failure during reset is terminal; there is no rollback to a partially
 * recycled set of shared objects. */
typedef struct {unsigned count,poison;uint64_t last_owner;} Reconnect;
typedef struct {void *ctx;int (*core)(void *,const VSession *,const WorkerJoin *,unsigned,unsigned);int (*life)(void *,const VSession *,const WorkerJoin *);int (*pin)(void *,const VSession *,const WorkerJoin *);} ReconnectOps;
static inline int rc_ready(const Reconnect *r,const VSession *s,const WorkerJoin *j,const RetireGate *g,uint64_t next,unsigned idx,unsigned flags){
 return r&&s&&j&&g&&!r->poison&&r->count<8&&next&&next!=s->owner&&next!=r->last_owner&&
 idx&&(flags==0x8802u||flags==0x8c02u)&&rb_reusable(s,j)&&rg_drained(g)&&rg_epoch(g)<UINT16_MAX;
}
static inline int rc_recycle(Reconnect *r,VSession *s,WorkerJoin *j,RetireGate *g,uint64_t next,unsigned idx,unsigned flags,const ReconnectOps *o){
 if(!rc_ready(r,s,j,g,next,idx,flags)||!o||!o->core||!o->life||!o->pin)return EBUSY;
 unsigned e=rg_epoch(g);r->last_owner=s->owner;
 int x=o->core(o->ctx,s,j,idx,flags);if(!x)x=o->life(o->ctx,s,j);if(!x)x=o->pin(o->ctx,s,j);
 if(!x&&!rg_reopen(g,e))x=ESTALE;
 if(x){r->poison=1;__atomic_store_n(&s->state,VS_QUARANTINED,__ATOMIC_RELEASE);return x;}
 *j=(WorkerJoin){.state=WJ_NEW,.uid=-1};r->count++;return 0;
}
#endif
