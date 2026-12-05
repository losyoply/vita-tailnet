/* Same native worker, active descriptor, payload admission still closed.
 * This observation never invokes link events, route writes or queue IO. */
#include "../resident-resume/resume_plan.h"
extern int vt_sleep_live(void);
int vn_resume_observe(unsigned index,ResumeObservation *o){
 if(!o||!index||!vt_sleep_inspect()||vt_sleep_live()||!own_thread()||state!=5||
    !initial_if_ok||!active_if_ok||if_observation_fault||native_uncertain||!resident_owned())return 0;
 uint32_t w=0,owner=0,f=0,w2=0,o2=0,f2=0;
 FlagObservation x={0},y={0};rd_current=(ResidentDiag){0};
 if(!vt_sleep_relink_sample(&w,&owner,&f)||w!=o->event||
    resident_read(&o->first,0,&x)||resident_read(&o->second,0,&y)||!x.valid||!y.valid||
    !vt_sleep_relink_sample(&w2,&o2,&f2)||w!=w2||owner!=o2||f!=f2||
    !ri_same(&initial_if,&active_if)||o->first.index!=index||native_uncertain)return 0;
 o->expected=active_if;o->owner_event=owner;o->shell_flags=f;
 o->snapshot_event=w;o->snapshot_sequence=1;o->sampled_ms=ksceKernelGetSystemTimeWide()/1000u;
 o->snapshot_valid=1;return 1;
}
