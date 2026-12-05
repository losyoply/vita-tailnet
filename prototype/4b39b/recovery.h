#ifndef VT_BACKGROUND_RECOVERY_H
#define VT_BACKGROUND_RECOVERY_H
#include "../4b39a/generated/host_route.h"
#include <errno.h>
/* Trusted, kernel-resident state model. No user-supplied route addresses
 * or pointers. Backend must supply independent interface/owner and
 * serialized read/write proofs; this is not a Vita syscall implementation.
 * Only fully observed active routes are eligible. An interrupted setup
 * before capture remains quarantined, never inferred from a MAC alone. */
enum { BR_EMPTY,BR_ARMED,BR_RECOVERING,BR_RESTORED,BR_QUARANTINED };
enum { BR_PEERS=5,BR_OWNED=1,BR_FALLBACK=2 };
typedef struct {HRSpec spec;Detail installed;} BRRoute;
typedef struct {
 uint64_t owner;uint32_t epoch;unsigned count,phase;
 Detail baseline;BRRoute routes[BR_PEERS];
} BRJournal;
typedef struct {
 void *ctx;
 /* Must establish retired original owner, quiescent data plane, exclusive
  * recovery worker, exact interface identity and immutable epoch. */
 int (*guard)(void *,uint64_t,uint32_t,unsigned);
 int (*underlay)(void *,const Detail *);
 /* read() returns BR_OWNED or BR_FALLBACK only with a fresh observation;
  * classifier still verifies exact recorded route/default below. */
 int (*read)(void *,uint32_t,Detail *);
 int (*remove)(void *,const HRSpec *,const Detail *);
 /* Must verify exact alias/flags, remove only that alias, set idle,
  * and prove same interface is retained (or already in that state). */
 int (*alias_idle)(void *,uint32_t,unsigned);
 int (*final_idle)(void *,uint32_t,unsigned);
} BROps;
static inline int br_capture(BRJournal *j,uint64_t owner,uint32_t epoch,const Detail *base,const BRRoute *routes,unsigned n){
 if(!j||j->phase!=BR_EMPTY||!owner||!epoch||!base||!routes||!n||n>BR_PEERS||!mr_default(base,base->index))return EINVAL;
 for(unsigned i=0;i<n;i++){
  const HRSpec *s=&routes[i].spec;
  if(s->owner!=owner||s->wifi!=base->index||!hr_exact(s,&routes[i].installed)||
     (i&&(s->own!=routes[0].spec.own||s->virt!=routes[0].spec.virt||s->peer<=routes[i-1].spec.peer)))return EACCES;
 }
 j->owner=owner;j->epoch=epoch;j->baseline=*base;j->count=n;memcpy(j->routes,routes,n*sizeof *routes);j->phase=BR_ARMED;return 0;
}
static inline int br_guard(const BRJournal *j,const BROps *o){return o->guard(o->ctx,j->owner,j->epoch,j->routes[0].spec.virt)&&o->underlay(o->ctx,&j->baseline);}
static inline int br_classify(const BRJournal *j,const BROps *o,unsigned i){
 Detail d={0};const BRRoute *r=&j->routes[i];int rc=o->read(o->ctx,r->spec.peer,&d);
 if(rc==BR_OWNED&&hr_exact(&r->spec,&d)&&mr_same(&r->installed,&d))return BR_OWNED;
 if(rc==BR_FALLBACK&&mr_default(&d,r->spec.wifi)&&mr_same(&j->baseline,&d))return BR_FALLBACK;
 return 0;
}
static inline int br_recover(BRJournal *j,const BROps *o){
 if(!j||j->phase!=BR_ARMED||!o||!o->guard||!o->underlay||!o->read||!o->remove||!o->alias_idle||!o->final_idle)return EINVAL;
 j->phase=BR_RECOVERING;
 if(!br_guard(j,o))goto fail;
 /* Reject an unexpected route before the first mutation. */
 for(unsigned i=0;i<j->count;i++)if(!br_classify(j,o,i))goto fail;
 for(unsigned i=j->count;i>0;i--){
  const BRRoute *r=&j->routes[i-1];if(!br_guard(j,o))goto fail;
  int s=br_classify(j,o,i-1);if(!s)goto fail;
  if(s==BR_OWNED){if(!br_guard(j,o)||o->remove(o->ctx,&r->spec,&r->installed))goto fail;}
  if(!br_guard(j,o)||br_classify(j,o,i-1)!=BR_FALLBACK)goto fail;
 }
 if(!br_guard(j,o))goto fail;
 const HRSpec *s=&j->routes[0].spec;
 if(o->alias_idle(o->ctx,s->own,s->virt)||!br_guard(j,o))goto fail;
 for(unsigned i=0;i<j->count;i++)if(br_classify(j,o,i)!=BR_FALLBACK)goto fail;
 if(!o->final_idle(o->ctx,s->own,s->virt)||!br_guard(j,o))goto fail;
 j->phase=BR_RESTORED;return 0;
fail:j->phase=BR_QUARANTINED;return ESTALE;
}
#endif
