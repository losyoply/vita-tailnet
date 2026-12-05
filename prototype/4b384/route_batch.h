#ifndef VT_ROUTE_BATCH_H
#define VT_ROUTE_BATCH_H
#include "network_plan.h"
#include "../4b382/generated/host_route.h"
#include <errno.h>
/* Group of the already hardware-tested exact /32 route transactions.
 * The interface/alias is created ONCE, by DAVita. Callers must serialize
 * against other owners; this module never creates a default or subnet route.
 * Only verified owned routes are eligible for removal. */
typedef struct {unsigned count,ready;HRVita entries[NP_PEERS];} RouteBatch;
typedef struct {
 int (*pre)(HRVita *);int (*fallback)(HRVita *);int (*add)(HRVita *);
 int (*live)(HRVita *);int (*remove)(HRVita *);
} RouteBatchOps;
static inline int rb_ops(const RouteBatchOps *o){return o&&o->pre&&o->fallback&&o->add&&o->live&&o->remove;}
static inline int rb_prepare(RouteBatch *b,const HRVita *primary,const uint32_t *peers,unsigned n,const RouteBatchOps *o){
 if(!b||b->count||!primary||!peers||!n||n>NP_PEERS||!rb_ops(o)||primary->spec.virt||!primary->spec.owner||
  !dr_tail(primary->spec.own)||!mr_default(&primary->baseline,primary->spec.wifi))return EINVAL;
 for(unsigned i=0;i<n;i++){
  if(!dr_tail(peers[i])||peers[i]==primary->spec.own||(i&&peers[i]<=peers[i-1]))return EINVAL;
 }
 for(unsigned i=0;i<n;i++){
  HRVita *r=&b->entries[i];*r=*primary;r->spec.peer=peers[i];r->state=HR_NEW;r->seq=0;memset(&r->installed,0,sizeof r->installed);
  int rc=o->pre(r);
  if(rc){memset(b,0,sizeof *b);return rc;}
 }
 b->count=n;return 0;
}
static inline int rb_bind(RouteBatch *b,unsigned virt,int (*guard)(void *,const HRSpec *,int),void *ctx){
 if(!b||!b->count||b->ready||!virt||virt>65535||!guard)return EINVAL;
 for(unsigned i=0;i<b->count;i++)if(b->entries[i].state!=HR_NEW||virt==b->entries[i].spec.wifi)return EINVAL;
 for(unsigned i=0;i<b->count;i++){
  b->entries[i].spec.virt=virt;b->entries[i].guard=guard;b->entries[i].ctx=ctx;
 }
 return 0;
}
static inline int rb_owns(const RouteBatch *b,const HRSpec *s){
 if(!b||!s)return 0;
 for(unsigned i=0;i<b->count;i++)if(s==&b->entries[i].spec&&hr_valid(s))return 1;
 return 0;
}
static inline int rb_remove(RouteBatch *b,const RouteBatchOps *o){
 if(!b||!b->count||!rb_ops(o))return EINVAL;
 b->ready=0;int err=0;
 /* Continue cleaning independently verified routes even if one failed.
  * An ambiguous or foreign route remains tracked, never blindly deleted. */
 for(unsigned i=b->count;i>0;i--){
  HRVita *r=&b->entries[i-1];
  if(r->state==HR_LIVE){int rc=o->remove(r);if(rc&&!err)err=rc;}
  if(r->state!=HR_NEW&&r->state!=HR_CLOSED){if(!err)err=ESTALE;continue;}
  if(o->fallback(r)&&!err)err=ESTALE;
 }
 return err;
}
static inline int rb_add(RouteBatch *b,const RouteBatchOps *o){
 if(!b||!b->count||b->ready||!rb_ops(o))return EINVAL;
 for(unsigned i=0;i<b->count;i++)if(b->entries[i].state!=HR_NEW||!hr_valid(&b->entries[i].spec))return EINVAL;
 /* A second complete preflight before ANY write. */
 for(unsigned i=0;i<b->count;i++)if(o->fallback(&b->entries[i]))return ESTALE;
 for(unsigned i=0;i<b->count;i++){
  int rc=o->add(&b->entries[i]);
  if(rc||b->entries[i].state!=HR_LIVE){int undo=rb_remove(b,o);return undo?undo:rc?rc:EIO;}
 }
 b->ready=1;return 0;
}
static inline int rb_live(RouteBatch *b,const RouteBatchOps *o){
 if(!b||!b->ready||!rb_ops(o))return ESTALE;
 for(unsigned i=0;i<b->count;i++)if(b->entries[i].state!=HR_LIVE||o->live(&b->entries[i])){b->ready=0;return ESTALE;}
 return 0;
}
#endif
