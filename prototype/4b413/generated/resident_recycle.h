#ifndef VT_RECYCLE_H
#define VT_RECYCLE_H
#include "life.h"
#include "native_owner.h"
#include "../4b30f/pin.h"
#include "../4b35e/epoch_gate.h"
#include "../4b354/session.h"
#include "../4b35a/worker_join.h"
#include "resident_boundary.h"
/* Internal only, never an IPC request. The sole lifecycle owner must hold
 * exclusive control after the independent worker reap. The session proof
 * is NOT generated here: missing firmware drain remains a hard blocker. */
static inline int recycle_permitted(const VSession *s,const WorkerJoin *j){
 return rb_reusable(s,j);
}
static inline int recycle_zero(const void *v,size_t n){const uint8_t *p=v;while(n--)if(*p++)return 0;return 1;}
/* Reuse the actual MultiLife object without recycling the channel lease.
 * Old callback and syscall admissions must have drained before this call.
 * Keep the gate sealed until every member of the new session is ready. */
static inline int recycle_life(MultiLife *m,const RetireGate *gate,const VSession *s,const WorkerJoin *j){
 if(!m||!gate||!recycle_permitted(s,j)||!rg_drained(gate)||rg_epoch(gate)>=UINT16_MAX||m->state!=ML_DEAD||!ml_stopped(m)||m->g||m->r||m->channel.active||m->channel.pid||!recycle_zero(m->channel.peer,sizeof m->channel.peer)||!recycle_zero(&m->channel.scratch,sizeof m->channel.scratch)||!recycle_zero(&m->channel.event,sizeof m->channel.event)||!recycle_zero(m->nonce,sizeof m->nonce)||!recycle_zero(&m->scratch,sizeof m->scratch))return ESTALE;
 uint64_t lease=m->channel.lease;
 if(lease==UINT64_MAX)return EOVERFLOW;
 explicit_bzero(m,sizeof *m);m->channel.lease=lease;return 0;
}
static inline int recycle_pin(Pin *p,const RetireGate *gate,const VSession *s,const WorkerJoin *j){
 if(!p||!gate||!recycle_permitted(s,j)||!rg_drained(gate)||rg_epoch(gate)>=UINT16_MAX||p->active||p->poison||p->object||!p->stop)return ESTALE;
 explicit_bzero(p,sizeof *p);return 0;
}
static inline int recycle_core(NO *o,GManager *g,const VSession *s,const WorkerJoin *j){
 if(!o||!g||!recycle_permitted(s,j)||o->state!=NO_DEAD||o->owner||o->generation||o->own||o->count||!recycle_zero(o->peers,sizeof o->peers)||g->active||g->count||cfg_ready()||cfg_local_ip()||cfg_peer_count()||g->lease==UINT64_MAX)return ESTALE;
 uint64_t lease=g->lease;gm_stop(g);if(g->lease!=lease)return EIO;explicit_bzero(o,sizeof *o);return 0;
}
#endif
