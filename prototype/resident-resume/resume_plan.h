#ifndef VT_RESIDENT_RESUME_PLAN_H
#define VT_RESIDENT_RESUME_PLAN_H

#include <stdint.h>
#include "../4b35f/resident.h"
#include "../4b405/wake_relink.h"
#include "../4b405/event_latch.h"

/* Policy only: no sockets, routes, attach/detach, or owner mutation here.
 * The existing network owner supplies fresh, independently verified data
 * and executes the requested action with the ordinary I/O gate closed.
 * A second suspend invalidates every observation from the first wake. */
enum ResumeAction {
    RR_WAIT, RR_PROBE, RR_REARM_LINK, RR_REPAIR_ROUTES,
    RR_REPAIR_TRANSPORT, RR_COMMIT, RR_RETIRE, RR_STOP
};
enum ResumeRoute { RR_ROUTE_UNKNOWN, RR_ROUTE_EXACT, RR_ROUTE_MISSING_OWNED, RR_ROUTE_CONFLICT };
enum ResumeTransport { RR_CONTROL=1u, RR_DERP=2u, RR_DIRECT=4u, RR_WIREGUARD=8u, RR_TRANSPORT_ALL=15u };

typedef struct {
    uint32_t event, ready_event, owner_event;
    uint32_t snapshot_event, underlay_generation;
    uint32_t snapshot_sequence;
    uint64_t now_ms, sampled_ms;
    RI expected, first, second;
    uint32_t shell_flags;
    unsigned stop_requested, owner_alive, native_uncertain, operations_drained;
    unsigned snapshot_valid, underlay_same, routes;
    unsigned transport_required, transport_checked, transport_healthy;
} ResumeObservation;

typedef struct {
    uint32_t event, underlay_generation;
    unsigned link_attempted, route_attempted, transport_attempted;
    uint32_t repair_sequence;
} ResumePlan;

typedef struct { enum ResumeAction action; unsigned repair_mask; } ResumeDecision;

ResumeDecision rr_decide(ResumePlan *plan, const ResumeObservation *observation);

#endif
