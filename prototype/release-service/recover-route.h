#ifndef VT_RECOVER_ROUTE_H
#define VT_RECOVER_ROUTE_H
#include "../native-sleep-isolated/forward-route.h"
/* Caller must hold separate post-wake cleanup authority. Existing route
 * guard still checks the immutable old plan, exact alias and quiet worker.
 * Preflight ALL routes before deleting any; unknown is never absence. */
int vt_host_route_retire_preflight(HRVita *);
int fr_recover_park(FreshRoute *,FFToken);
#endif
