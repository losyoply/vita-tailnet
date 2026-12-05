#ifndef VT_REBASE_GATE_H
#define VT_REBASE_GATE_H
#include "host_route.h"
#include "offline_flow.h"
/* Require the same physical WLAN interface. DHCP may change IPv4/gateway,
 * but never use a default route through another interface or the VPN.
 * This is observation, not a route ownership token. */
static inline int rebase_default(const Detail *d,unsigned wifi,unsigned virt){
 return d&&wifi&&wifi!=virt&&mr_default(d,wifi)&&!dr_tail(d->ifa)&&!dr_tail(d->gw);
}
typedef struct {Detail base;int valid;} RebaseGate;
static inline unsigned rebase_observe(RebaseGate *g,OfflineFlow *f,
 const Detail *d,unsigned wifi,unsigned virt){
 if(!rebase_default(d,wifi,virt)){g->valid=0;return OF_PROBE_UNKNOWN;}
 if(!g->valid||!mr_same(&g->base,d)){
  f->samples=0;f->stable_since=0;g->base=*d;g->valid=1;
 }
 return OF_PROBE_READY;
}
static inline int rebase_commit(const RebaseGate *g,const Detail *d,unsigned wifi,unsigned virt){
 return g->valid&&rebase_default(d,wifi,virt)&&mr_same(&g->base,d);
}
#endif
