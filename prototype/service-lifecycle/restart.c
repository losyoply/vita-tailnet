#include "restart.h"

enum VtRestartResult vt_restart(VtService *s,const VtRestartOps *o,int fresh){
 if(!s||!o||!o->exited||!o->request_exit||!o->drain||!o->parked)return VTR_ERROR;
 VtOwner *v=&s->owner;
 if(!v->pid)return s->routes.phase==VRR_EMPTY?VTR_START:VTR_ERROR;
 if(!v->fenced&&fresh&&!o->exited(o->ctx,v))return VTR_ATTACH;
 if(!vt_fence(v,v->generation))return VTR_ERROR;
 if(!o->exited(o->ctx,v))return o->request_exit(o->ctx,v)==0?VTR_WAIT:VTR_ERROR;
 if(!o->drain(o->ctx,v))return VTR_WAIT;
 /* No old process acknowledgment. No deletion without a trusted record.
  * A future kernel-owned mutation backend must complete its own journal
  * before interruption can occur; partial setup is deliberately blocked. */
 if(s->routes.phase!=VRR_EMPTY){
  if(s->routes.intent.pid!=v->pid)return VTR_ERROR;
  if(s->routes.phase==VRR_PARKED){if(!o->route.guard||!o->route.parked||!o->route.guard(o->route.ctx,&s->routes.intent)||!o->route.parked(o->route.ctx,&s->routes.intent))return VTR_ERROR;}
  else if(s->routes.phase!=VRR_INSTALLED||!vrr_recover(&s->routes,&o->route))return VTR_ERROR;
 }
 if(!o->parked(o->ctx,v)||!o->exited(o->ctx,v)||!o->drain(o->ctx,v))return VTR_ERROR;
 if(!vt_release(v,v->generation,1,1,1))return VTR_ERROR;
 memset(&s->routes,0,sizeof s->routes);
 return VTR_START;
}
