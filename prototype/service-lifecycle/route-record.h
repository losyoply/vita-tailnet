#ifndef VT_ROUTE_RECORD_H
#define VT_ROUTE_RECORD_H
#include "../4b413/generated/host_route.h"
/* Single retained route record. Native reads, not daemon reports, establish
 * the baseline and installed route snapshot. Exact interface identity and
 * exclusive recovery admission remain platform-adapter prerequisites. */
enum { VRR_EMPTY,VRR_INTENT,VRR_INSTALLED,VRR_PARKED };
typedef struct { uint32_t pid,session,native,shell,own,wifi,virt,count,peers[5],control; NURelays relays; } VtRouteIntent;
typedef struct { Detail baseline,installed[5]; } VtRouteReport;
typedef struct { unsigned phase; VtRouteIntent intent; VtRouteReport report; } VtRouteRecord;
/* No active VPN routes; the retained interface has the original /30.
 * Caller must independently verify park and absence of pending mutation. */
static inline int vrr_parked_record(VtRouteRecord *r,uint32_t pid,uint32_t session,uint32_t native,uint32_t shell,unsigned wifi,unsigned virt){
 if(!r||!pid||!session||!wifi||wifi>65535||!virt||virt>65535||wifi==virt||r->phase==VRR_INTENT)return 0;
 memset(r,0,sizeof *r);r->phase=VRR_PARKED;r->intent=(VtRouteIntent){.pid=pid,.session=session,.native=native,.shell=shell,.wifi=wifi,.virt=virt};return 1;
}
static inline int vrr_begin(VtRouteRecord *r,const VtRouteIntent *i){
 if(r->phase!=VRR_EMPTY||!i->pid||!i->session||!i->count||i->count>5||!i->wifi||!i->virt||i->wifi==i->virt||i->virt>65535||!dr_tail(i->own)||!i->control||dr_tail(i->control)||!nu_valid(&i->relays))return 0;
 for(unsigned n=0;n<i->count;n++)if(!dr_tail(i->peers[n])||i->peers[n]==i->own||(n&&i->peers[n]<=i->peers[n-1]))return 0;
 r->intent=*i;r->phase=VRR_INTENT;return 1;
}
static inline int vrr_matches(const VtRouteRecord *r,uint32_t pid,uint32_t session,uint32_t native,uint32_t shell){
 return r->phase!=VRR_EMPTY&&r->intent.pid==pid&&r->intent.session==session&&r->intent.native==native&&r->intent.shell==shell;
}
/* Implemented by the authorized syscall-context adapter. Read returns a
 * freshly parsed route; guard covers owner, native epoch and exact interface. */
typedef struct {
 void *ctx;
 int (*guard)(void *,const VtRouteIntent *);
 MRRead read;
 int (*remove)(void *,const HRSpec *,const Detail *);
 int (*park)(void *,const VtRouteIntent *);
 int (*parked)(void *,const VtRouteIntent *);
} VtRouteOps;
int vrr_capture(VtRouteRecord *,const VtRouteIntent *,const VtRouteOps *);
int vrr_observe_installed(VtRouteRecord *,const VtRouteOps *);
int vrr_verify_fallback(const VtRouteRecord *,const VtRouteOps *);
int vrr_clear_live(VtRouteRecord *,const VtRouteOps *);
/* Preserve the journal until alias and retained-interface checks finish. */
int vrr_remove_owned(VtRouteRecord *,const VtRouteOps *);
int vrr_recover(VtRouteRecord *,const VtRouteOps *);
#endif
