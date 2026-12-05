#ifndef VT_FRESH_FORWARD_ROUTE_H
#define VT_FRESH_FORWARD_ROUTE_H
#include "forward-session.h"
#include "../4b413/generated/host_route.h"
/* The hardware route backend uses the existing production virtual peer
 * MAC (02:56:54:30:02:01). Do not mix it with a diagnostic fixture MAC.
 * All mutation is serialized on the supervisor's route owner thread. */
enum { FR_EMPTY,FR_CAPTURED,FR_LIVE,FR_PARKED,FR_QUARANTINED };
typedef struct {FFToken token;uint32_t own,control,peers[ME_N];NURelays relays;unsigned count,wifi,virt;} FRPlan;
typedef struct {
 void *ctx;
 /* Must prove the current generation and native interface, and that
  * the authenticated NetMap grants exactly these peers. */
 int (*owner)(void *,const FRPlan *);
 /* Absent before capture, exact local /32 and UP/RUNNING before add. */
 int (*alias)(void *,const FRPlan *,int present);
 /* Must independently verify no old packet worker can touch routes. */
 int (*quiesced)(void *,FFToken);
} FRProof;
typedef struct {FRPlan plan;FRProof proof;HRVita routes[ME_N];unsigned state;} FreshRoute;
int fr_capture(FreshRoute *,const FRPlan *,const FRProof *);
int fr_install(FreshRoute *,FFToken);
int fr_live(FreshRoute *,FFToken);
int fr_park(FreshRoute *,FFToken);
#endif
