#ifndef VT_RECOVERY_ROUTE_PHASE_H
#define VT_RECOVERY_ROUTE_PHASE_H
#include "../4b39b/recovery.h"
/* Route-only stage of emergency recovery. This deliberately cannot
 * certify alias removal, native queue retirement or permission to rearm. */
enum { RR_PENDING,RR_REMOVING,RR_ROUTES_RESTORED,RR_FAILED };
typedef struct {unsigned state,removed;} RRProgress;
static inline int rr_remove_routes(RRProgress *r,const BRJournal *j,const BROps *o){
 if(!r||r->state!=RR_PENDING||!j||j->phase!=BR_ARMED||!j->count||j->count>BR_PEERS||!o||!o->guard||!o->underlay||!o->read||!o->remove)return EINVAL;
 r->state=RR_REMOVING;
 if(!br_guard(j,o))goto fail;
 for(unsigned i=0;i<j->count;i++)if(!br_classify(j,o,i))goto fail;
 for(unsigned i=j->count;i>0;i--){
  if(!br_guard(j,o))goto fail;
  int s=br_classify(j,o,i-1);if(!s)goto fail;
  if(s==BR_OWNED){const BRRoute *x=&j->routes[i-1];if(!br_guard(j,o)||o->remove(o->ctx,&x->spec,&x->installed))goto fail;r->removed++;}
  if(!br_guard(j,o)||br_classify(j,o,i-1)!=BR_FALLBACK)goto fail;
 }
 for(unsigned i=0;i<j->count;i++)if(br_classify(j,o,i)!=BR_FALLBACK)goto fail;
 if(!br_guard(j,o))goto fail;
 r->state=RR_ROUTES_RESTORED;return 0;
fail:r->state=RR_FAILED;return ESTALE;
}
#endif
