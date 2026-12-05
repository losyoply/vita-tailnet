#ifndef VT_RETAIN_REPAIR_H
#define VT_RETAIN_REPAIR_H
#include <stdint.h>
/* Reconcile the installed network plane, not the transport lifetime.
 * Every operation is under the caller's generation-bound pause lease.
 * Unknown is not missing. No delete, detach, or route replacement API. */
enum { RP_UNKNOWN, RP_EXACT, RP_MISSING };
enum { RP_FAILED, RP_RETAINED, RP_WAIT, RP_REPAIRED };
typedef struct {
 void *ctx;
 int (*lease)(void *);
 unsigned (*interface)(void *);
 unsigned (*route)(void *,unsigned);
 int (*enable)(void *);
 int (*add)(void *,unsigned);
} RetainRepair;
static inline unsigned rp_reconcile(const RetainRepair *o,unsigned n){
 if(!o||!o->lease||!o->interface||!o->route||!o->enable||!o->add||!n||n>5||!o->lease(o->ctx))return RP_FAILED;
 unsigned state=o->interface(o->ctx),changed=0,missing=0;
 if(state!=RP_EXACT&&state!=RP_MISSING)return RP_FAILED;
 /* Preflight every peer before any writes; never infer a missing route
  * from a failed read or an unexpected interface. */
 for(unsigned i=0;i<n;i++){
  if(!o->lease(o->ctx))return RP_FAILED;
  unsigned r=o->route(o->ctx,i);if(r==RP_MISSING)missing|=1u<<i;else if(r!=RP_EXACT)return RP_FAILED;
 }
 if(!o->lease(o->ctx))return RP_FAILED;
 if(state==RP_MISSING){
  if(!o->enable(o->ctx)||!o->lease(o->ctx))return RP_FAILED;
  changed=1;state=o->interface(o->ctx);
  if(state==RP_MISSING)return RP_WAIT;
  if(state!=RP_EXACT)return RP_FAILED;
 }
 for(unsigned i=0;i<n;i++){
  if(!o->lease(o->ctx))return RP_FAILED;
  unsigned r=o->route(o->ctx,i);
  if(r==RP_EXACT)continue;
  if(r!=RP_MISSING||!(missing&(1u<<i))||!o->lease(o->ctx)||!o->add(o->ctx,i)||!o->lease(o->ctx)||o->route(o->ctx,i)!=RP_EXACT)return RP_FAILED;
  changed=1;
 }
 if(!o->lease(o->ctx)||o->interface(o->ctx)!=RP_EXACT)return RP_FAILED;
 for(unsigned i=0;i<n;i++)if(!o->lease(o->ctx)||o->route(o->ctx,i)!=RP_EXACT)return RP_FAILED;
 return o->lease(o->ctx)?(changed?RP_REPAIRED:RP_RETAINED):RP_FAILED;
}
#endif
