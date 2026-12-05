#ifndef VT_RESIDENT_BOUNDARY_H
#define VT_RESIDENT_BOUNDARY_H
#include "../4b368/proof.h"
/* Separate policy for a bounded same-process, same-peer diagnostic.
 * RX buffers already transferred to net_ps remain net_ps-owned.
 * This is NOT proof of firmware RX completion or a general-purpose
 * permission to unload, detach, change identity, or switch peers. */
enum {RB_RESIDENT=128u,RB_DISCARD=256u,RB_REQUIRED=(VS_ALL^VS_NATIVE_DRAIN)|RB_RESIDENT,RB_DISCARD_REQUIRED=(VS_ALL^VS_NATIVE_DRAIN)|RB_DISCARD};
static inline int rb_reusable(const VSession *s,const WorkerJoin *j){
 return s&&j&&vs_state(s)==VS_REUSABLE&&(s->proof==RB_REQUIRED||s->proof==RB_DISCARD_REQUIRED)&&
 wj_state(j)==WJ_JOINED&&j->uid==-1&&!j->result;
}
static inline int rb_publish(VSession *s,const WorkerJoin *j,int clean,int drained,int tx_empty,int owned,int fault){
 if(!clean||!drained||!tx_empty||!owned||fault||!s||!j||
    vs_state(s)!=VS_RETAINED||s->proof!=(VS_ALL^(VS_NATIVE_DRAIN|VS_WORKER_END)))return ESTALE;
 if(rp_join(s,j))return ESTALE;
 s->proof|=RB_RESIDENT;
 __atomic_store_n(&s->state,VS_REUSABLE,__ATOMIC_RELEASE);return 0;
}
/* A separate proof: old crypto/channel/worker are retired and the
 * descriptor is known idle, but firmware TX was NOT certified empty.
 * Reuse must run the existing bounded live TX discard before arming.
 * No permission for RX access, detach, unload, or uncertain recovery. */
static inline int rb_publish_discard(VSession *s,const WorkerJoin *j,int clean,int explicit_abort,int owned,int tx_attempted,int fault){
 if(!clean||!explicit_abort||!owned||tx_attempted||fault||!s||!j||
    vs_state(s)!=VS_RETAINED||s->proof!=(VS_ALL^(VS_NATIVE_DRAIN|VS_WORKER_END)))return ESTALE;
 if(rp_join(s,j))return ESTALE;
 s->proof|=RB_DISCARD;
 __atomic_store_n(&s->state,VS_REUSABLE,__ATOMIC_RELEASE);return 0;
}
/* Only for the live, verified interface before admitting the new
 * transport. Bounded discard using the existing driver-owned dequeue
 * and free contract; never inspect RX buffers or call during suspension. */
typedef struct {void *ctx;int (*live)(void *);uint32_t (*kicks)(void *);int (*take)(void *);} RBFlushOps;
static inline int rb_flush(const RBFlushOps *o,unsigned *dropped){
 if(!o||!dropped||!o->live||!o->kicks||!o->take)return EINVAL;
 *dropped=0;
 for(unsigned i=0;i<32;i++){
  if(!o->live(o->ctx))return ESTALE;
  uint32_t before=o->kicks(o->ctx);
  int r=o->take(o->ctx);
  uint32_t after=o->kicks(o->ctx);
  if(r<0||r>1||after<before)return EIO;
  if(r==1)(*dropped)++;
  if(!o->live(o->ctx))return ESTALE;
  if(!r&&before==after&&after==o->kicks(o->ctx))return 0;
 }
 return EBUSY;
}
#endif
