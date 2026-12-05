#include <assert.h>
#include <stdio.h>
#include "resume_plan.h"

static ResumeObservation healthy(void) {
    RI r={.desc=0x1000,.container=0x2000,.ifnet=0x3000,.index=4,.flags=0x8843,.mtu=1500};
    return (ResumeObservation){.event=6,.ready_event=6,.owner_event=0,.snapshot_event=6,
        .underlay_generation=1,.snapshot_sequence=1,.now_ms=3000,.sampled_ms=2900,
        .expected=r,.first=r,.second=r,.shell_flags=0x8843,
        .owner_alive=1,.operations_drained=1,.snapshot_valid=1,.underlay_same=1,
        .routes=RR_ROUTE_EXACT,.transport_required=RR_TRANSPORT_ALL,
        .transport_checked=RR_TRANSPORT_ALL,.transport_healthy=RR_TRANSPORT_ALL};
}

static void flags(ResumeObservation *o, unsigned f) {o->first.flags=o->second.flags=o->shell_flags=f;}
static void run(void) {
    ResumePlan p={0}; ResumeObservation o=healthy();
    assert(rr_decide(&p,&o).action==RR_COMMIT);
    o.stop_requested=1;assert(rr_decide(&p,&o).action==RR_STOP);
    o=healthy();o.owner_alive=0;assert(rr_decide(&p,&o).action==RR_RETIRE);
    o=healthy();o.event=5;assert(rr_decide(&p,&o).action==RR_WAIT);
    o=healthy();o.operations_drained=0;assert(rr_decide(&p,&o).action==RR_WAIT);
    o=healthy();o.ready_event=2;assert(rr_decide(&p,&o).action==RR_WAIT);
    o=healthy();o.snapshot_event=2;assert(rr_decide(&p,&o).action==RR_PROBE);
    o=healthy();o.now_ms=10000;assert(rr_decide(&p,&o).action==RR_PROBE);
    o=healthy();o.second.index++;assert(rr_decide(&p,&o).action==RR_RETIRE);
    o=healthy();o.shell_flags=3;assert(rr_decide(&p,&o).action==RR_PROBE);
    o=healthy();o.underlay_same=0;assert(rr_decide(&p,&o).action==RR_RETIRE);
    o=healthy();o.routes=RR_ROUTE_CONFLICT;assert(rr_decide(&p,&o).action==RR_RETIRE);
    o=healthy();flags(&o,0x8842);assert(rr_decide(&p,&o).action==RR_RETIRE);
    o=healthy();flags(&o,0x8803);assert(rr_decide(&p,&o).action==RR_REARM_LINK);
    assert(rr_decide(&p,&o).action==RR_PROBE);
    o.snapshot_sequence++;assert(rr_decide(&p,&o).action==RR_RETIRE);
    flags(&o,0x8843);o.snapshot_sequence++;assert(rr_decide(&p,&o).action==RR_COMMIT);
    o.routes=RR_ROUTE_MISSING_OWNED;assert(rr_decide(&p,&o).action==RR_REPAIR_ROUTES);
    assert(rr_decide(&p,&o).action==RR_PROBE);
    o.snapshot_sequence++;assert(rr_decide(&p,&o).action==RR_RETIRE);
    o.routes=RR_ROUTE_EXACT;o.transport_checked=RR_DIRECT;assert(rr_decide(&p,&o).action==RR_PROBE);
    o.transport_checked=RR_TRANSPORT_ALL;o.transport_healthy&=~RR_DIRECT;
    ResumeDecision d=rr_decide(&p,&o);assert(d.action==RR_REPAIR_TRANSPORT&&d.repair_mask==RR_DIRECT);
    assert(rr_decide(&p,&o).action==RR_PROBE);
    o.snapshot_sequence++;assert(rr_decide(&p,&o).action==RR_RETIRE);
    o.transport_healthy=RR_TRANSPORT_ALL&~RR_DERP;
    d=rr_decide(&p,&o);assert(d.action==RR_REPAIR_TRANSPORT&&d.repair_mask==RR_DERP);
    o.transport_healthy=RR_TRANSPORT_ALL;o.snapshot_sequence++;assert(rr_decide(&p,&o).action==RR_COMMIT);
    /* A fresh wake cannot consume old observations or old attempt state. */
    o.event=9;assert(rr_decide(&p,&o).action==RR_WAIT);
    o.event=o.ready_event=10;o.owner_event=6;
    assert(rr_decide(&p,&o).action==RR_PROBE);
    o.snapshot_event=10;flags(&o,0x8803);assert(rr_decide(&p,&o).action==RR_REARM_LINK);
    o.stop_requested=1;assert(rr_decide(&p,&o).action==RR_STOP);
}
int main(void) {for(unsigned i=0;i<10000;i++)run();puts("RESIDENT_RESUME_PLAN_PASS: 10000 sequences, selective recovery, stale generation, conflicting routes, stop precedence");}
