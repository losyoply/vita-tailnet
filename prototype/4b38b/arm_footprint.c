#include "plan_adapter.h"
#include "life.h"
#include "user.h"
#include "edge-burst.h"
/* ARM object section sizes of candidate state, not a deployable module.
 * Separate symbols make the memory budget auditable with nm. */
Provision footprint_provision;
NO footprint_owner;
GManager footprint_scheduler;
MultiLife footprint_ipc;
UPump footprint_user;
ME footprint_edge;
