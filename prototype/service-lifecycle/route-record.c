#include "route-record.h"
/* No route address or interface index supplied by a replacement daemon. */
static int valid_ops(const VtRouteOps *o){return o&&o->guard&&o->read;}
static int fallback(const VtRouteIntent *i,const Detail *base,const VtRouteOps *o,uint32_t ip){
 Detail d={0};return o->read(o->ctx,ip,!ip,"wlan0",&d)&&mr_default(&d,i->wifi)&&mr_same(base,&d);
}
static int underlay(const VtRouteIntent *i,const Detail *base,const VtRouteOps *o){
 if(!o->guard(o->ctx,i)||!fallback(i,base,o,0)||!fallback(i,base,o,i->control))return 0;
 for(unsigned n=0;n<i->relays.count;n++)if(!fallback(i,base,o,i->relays.ip[n]))return 0;
 return o->guard(o->ctx,i);
}
static HRSpec spec(const VtRouteIntent *i,unsigned n){return (HRSpec){i->own,i->peers[n],i->wifi,i->virt,i->session};}
int vrr_capture(VtRouteRecord *r,const VtRouteIntent *i,const VtRouteOps *o){
 if(!r||!i||!valid_ops(o)||!vrr_begin(r,i))return 0;
 Detail *base=&r->report.baseline;
 if(o->guard(o->ctx,i)&&o->read(o->ctx,0,1,"wlan0",base)&&mr_default(base,i->wifi)&&underlay(i,base,o)&&fallback(i,base,o,i->own)){
  unsigned n=0;for(;n<i->count;n++)if(!fallback(i,base,o,i->peers[n]))break;
  if(n==i->count&&underlay(i,base,o))return 1;
 }
 /* Capture happens before the caller is granted any route mutation. */
 memset(r,0,sizeof *r);return 0;
}
int vrr_observe_installed(VtRouteRecord *r,const VtRouteOps *o){
 if(!r||r->phase!=VRR_INTENT||!valid_ops(o)||!underlay(&r->intent,&r->report.baseline,o))return 0;
 const VtRouteIntent *i=&r->intent;
 for(unsigned n=0;n<i->count;n++){
  HRSpec s=spec(i,n);Detail *d=&r->report.installed[n];
  if(!o->read(o->ctx,s.peer,0,"other0",d)||!hr_exact(&s,d)||!o->guard(o->ctx,i))return 0;
 }
 if(!underlay(i,&r->report.baseline,o))return 0;
 r->phase=VRR_INSTALLED;return 1;
}
/* 1 exact previously observed route, 2 proven fallback, 0 unknown/foreign. */
static int classify(const VtRouteRecord *r,const VtRouteOps *o,unsigned n){
 const VtRouteIntent *i=&r->intent;HRSpec s=spec(i,n);Detail d={0};
 if(o->read(o->ctx,s.peer,0,"other0",&d)&&hr_exact(&s,&d)&&mr_same(&d,&r->report.installed[n]))return 1;
 return fallback(i,&r->report.baseline,o,s.peer)?2:0;
}
int vrr_verify_fallback(const VtRouteRecord *r,const VtRouteOps *o){
 if(!r||r->phase!=VRR_INSTALLED||!valid_ops(o)||!underlay(&r->intent,&r->report.baseline,o))return 0;
 for(unsigned n=0;n<r->intent.count;n++)if(classify(r,o,n)!=2)return 0;
 return underlay(&r->intent,&r->report.baseline,o);
}
/* Existing same-owner wake/stop path has already restored its alias.
 * Independently confirm all peer routes use the current WLAN default.
 * Unlike recovery from death, a live owner may have rebased the WLAN. */
int vrr_clear_live(VtRouteRecord *r,const VtRouteOps *o){
 if(!r||r->phase!=VRR_INSTALLED||!valid_ops(o)||!o->guard(o->ctx,&r->intent))return 0;
 const VtRouteIntent *i=&r->intent;Detail b={0};
 if(!o->read(o->ctx,0,1,"wlan0",&b)||!mr_default(&b,i->wifi)||!underlay(i,&b,o)||!fallback(i,&b,o,i->own))return 0;
 for(unsigned n=0;n<i->count;n++)if(!fallback(i,&b,o,i->peers[n]))return 0;
 if(!underlay(i,&b,o))return 0;
 memset(r,0,sizeof *r);return 1;
}
int vrr_remove_owned(VtRouteRecord *r,const VtRouteOps *o){
 if(!r||r->phase!=VRR_INSTALLED||!valid_ops(o)||!o->remove||!underlay(&r->intent,&r->report.baseline,o))return 0;
 /* Whole-plan preflight before any removal. No blind deletes or default
  * route changes. If interrupted, the same immutable record remains. */
 for(unsigned n=0;n<r->intent.count;n++)if(!classify(r,o,n))return 0;
 for(unsigned j=r->intent.count;j>0;j--){unsigned n=j-1;
  if(!underlay(&r->intent,&r->report.baseline,o))return 0;
  int c=classify(r,o,n);if(!c)return 0;
  if(c==1){HRSpec s=spec(&r->intent,n);if(!o->guard(o->ctx,&r->intent)||o->remove(o->ctx,&s,&r->report.installed[n]))return 0;}
  if(!o->guard(o->ctx,&r->intent)||classify(r,o,n)!=2)return 0;
 }
 return vrr_verify_fallback(r,o);
}
int vrr_recover(VtRouteRecord *r,const VtRouteOps *o){
 if(!o||!o->park||!o->parked||!vrr_remove_owned(r,o)||!o->guard(o->ctx,&r->intent)||o->park(o->ctx,&r->intent)||!o->parked(o->ctx,&r->intent)||!vrr_verify_fallback(r,o))return 0;
 memset(r,0,sizeof *r);return 1;
}
