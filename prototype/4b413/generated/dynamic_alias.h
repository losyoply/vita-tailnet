#ifndef VT_DYNAMIC_ALIAS_H
#define VT_DYNAMIC_ALIAS_H
#include "host_route.h"
#include "route_batch.h"
#include "../4b2f2/final-identity.h"
typedef struct {HRVita route;RouteBatch routes;Buffer before,a,b;int count,fd;uint32_t wifi_flags,initial_flags,idle_flags;unsigned phase,cleanup_stage,resident;int (*owner)(void *,uint64_t,int);void *ctx;} DAVita;
enum {DA_NEW,DA_CAPTURED,DA_ATTACHED,DA_UNCERTAIN,DA_LIVE,DA_CLOSED,DA_ADDRESS,DA_IDLE};
/* Caller performs the already-proven native interface attach between capture
 * and add. owner() must verify pinned worker and quiescence when requested. */
int da_capture(DAVita *,const HRSpec *,uint32_t,uint32_t,const Detail *,int,int (*)(void *,uint64_t,int),void *);
int da_recapture(DAVita *,const DAVita *,const HRSpec *,uint32_t,uint32_t,const Detail *,int,unsigned,int (*)(void *,uint64_t,int),void *);
int da_prepare_network_routes(DAVita *,const NPPlan *,const NURelays *);
int da_add(DAVita *);
int da_set_address(DAVita *);
int da_set_route(DAVita *);
int da_live(DAVita *);
int da_remove(DAVita *);
unsigned da_resume_retained(DAVita *,uint32_t,int (*)(uint32_t));
#endif
