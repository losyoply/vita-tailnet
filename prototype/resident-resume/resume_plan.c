#include "resume_plan.h"

static ResumeDecision action(enum ResumeAction a, unsigned mask) {
    return (ResumeDecision){a, mask};
}

ResumeDecision rr_decide(ResumePlan *p, const ResumeObservation *o) {
    if (o->stop_requested) return action(RR_STOP, 0);
    if (!o->owner_alive || o->native_uncertain) return action(RR_RETIRE, 0);
    if ((o->event & 3u) == EL_FAILED) return action(RR_RETIRE, 0);
    if ((o->event & 3u) != EL_WAKE || o->event != o->ready_event)
        return action(RR_WAIT, 0);
    if (o->event <= o->owner_event) return action(RR_WAIT, 0);

    if (p->event != o->event) {
        *p = (ResumePlan){.event=o->event, .underlay_generation=o->underlay_generation};
    }
    if (p->underlay_generation != o->underlay_generation) return action(RR_RETIRE, 0);

    /* No network mutation while old route or transport work is in flight. */
    if (!o->operations_drained) return action(RR_WAIT, 0);
    if (!o->snapshot_valid || !o->snapshot_sequence || o->snapshot_sequence <= p->repair_sequence || o->snapshot_event != o->event ||
        !wl_fresh(o->now_ms, o->sampled_ms)) return action(RR_PROBE, 0);

    /* Never reuse an unfamiliar descriptor, interface index or MTU. */
    if (!o->expected.desc || !o->expected.index ||
        !ri_same(&o->expected, &o->first) || !ri_same(&o->first, &o->second))
        return action(RR_RETIRE, 0);
    if (!wl_flags(o->first.flags) || o->first.flags != o->second.flags ||
        o->first.flags != o->shell_flags) return action(RR_PROBE, 0);

    /* Changed underlay must go through the existing verified retirement
     * and rebase path until an in-place rebase implementation exists. */
    if (!o->underlay_same || o->routes == RR_ROUTE_CONFLICT)
        return action(RR_RETIRE, 0);
    if (o->routes != RR_ROUTE_EXACT && o->routes != RR_ROUTE_MISSING_OWNED)
        return action(RR_PROBE, 0);

    if (!wl_ready(o->first.flags)) {
        /* Existing reference link-up notification is allowed only for an
         * already administratively UP interface; never turn on an unknown one. */
        if (!(o->first.flags & 1u) || p->link_attempted) return action(RR_RETIRE, 0);
        p->link_attempted = 1;
        p->repair_sequence = o->snapshot_sequence;
        return action(RR_REARM_LINK, 0);
    }
    if (o->routes == RR_ROUTE_MISSING_OWNED) {
        if (p->route_attempted) return action(RR_RETIRE, 0);
        p->route_attempted = 1;
        p->repair_sequence = o->snapshot_sequence;
        return action(RR_REPAIR_ROUTES, 0);
    }

    unsigned needed = o->transport_required;
    if (!needed || (needed & ~RR_TRANSPORT_ALL)) return action(RR_RETIRE, 0);
    if ((o->transport_checked & needed) != needed) return action(RR_PROBE, 0);
    unsigned failed = needed & ~o->transport_healthy;
    if (failed) {
        if (failed & p->transport_attempted) return action(RR_RETIRE, 0);
        p->transport_attempted |= failed;
        p->repair_sequence = o->snapshot_sequence;
        return action(RR_REPAIR_TRANSPORT, failed);
    }
    return action(RR_COMMIT, 0);
}
