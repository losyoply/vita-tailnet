#include "recover-route.h"
#include <errno.h>
int fr_recover_park(FreshRoute *r,FFToken old){
 if(!r||r->state!=FR_LIVE||old.serial!=r->plan.token.serial||old.native!=r->plan.token.native||old.shell!=r->plan.token.shell||!r->proof.owner||!r->proof.alias||!r->proof.quiesced)return ESTALE;
 if(r->proof.owner(r->proof.ctx,&r->plan)!=1||r->proof.alias(r->proof.ctx,&r->plan,1)!=1||r->proof.quiesced(r->proof.ctx,old)!=1)return EACCES;
 for(unsigned i=0;i<r->plan.count;i++){int rc=vt_host_route_retire_preflight(&r->routes[i]);if(rc){r->state=FR_QUARANTINED;return rc;}}
 return fr_park(r,old);
}
