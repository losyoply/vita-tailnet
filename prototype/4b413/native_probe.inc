/* Same native worker, active descriptor, payload admission still closed.
 * This observation never invokes link events, route writes or queue IO. */
#include "../resident-resume/resume_plan.h"
#include "../resident-resume/resume_flag_read.h"
extern int vt_sleep_live(void);
static unsigned resume_native_stage,resume_native_read,resume_native_reason,resume_native_flags;
static uint32_t resume_link_attempt;
unsigned vn_resume_detail(unsigned i){switch(i){case 0:return resume_native_stage;case 1:return resume_native_read;case 2:return resume_native_reason;case 3:return resume_native_flags;default:return 0;}}
unsigned vn_resume_stage(void){return resume_native_stage;}
int vn_resume_observe(unsigned index,ResumeObservation *o){
 resume_native_stage=1;resume_native_read=resume_native_reason=resume_native_flags=0;
 if(!o||!index||!vt_sleep_inspect()||vt_sleep_live()||!own_thread()||state!=5||
    !initial_if_ok||!active_if_ok||if_observation_fault||native_uncertain||!resident_owned())return 0;
 resume_native_stage=2;
 uint32_t w=0,owner=0,f=0,w2=0,o2=0,f2=0;
 FlagObservation x={0},y={0};rd_current=(ResidentDiag){0};
 if(!vt_sleep_relink_sample(&w,&owner,&f)||w!=o->event)return 0;
 o->shell_flags=f;resume_native_stage=3;
 uint32_t expected=resume_flag_expected(initial_if.flags,f);
 resume_native_read=resident_read(&o->first,expected,&x);
 if(!resume_native_read)resume_native_read=resident_read(&o->second,expected,&y);
 resume_native_reason=rd_current.read_reason;resume_native_flags=(x.valid?1u:0u)|(y.valid?2u:0u)|((x.raw>UINT16_MAX)?4u:0u)|((y.raw>UINT16_MAX)?8u:0u);
 if(resume_native_read||!resume_flag_pair(&o->first,&o->second,&x,&y,f))return 0;
 resume_native_stage=4;
 if(!vt_sleep_relink_sample(&w2,&o2,&f2)||w!=w2||owner!=o2||f!=f2)return 0;
 resume_native_stage=5;
 if(!ri_same(&initial_if,&active_if)||o->first.index!=index||native_uncertain)return 0;
 o->expected=active_if;o->owner_event=owner;o->shell_flags=f;
 o->snapshot_event=w;o->snapshot_sequence=1;o->sampled_ms=ksceKernelGetSystemTimeWide()/1000u;
 o->snapshot_valid=1;resume_native_stage=6;return 1;
}

/* Sole native worker, paused owner; the independently sampled UP bit
 * is a prerequisite, never infer it from the user's ioctl return. */
int vn_resume_link(uint32_t w,unsigned index){
 ResumeObservation o={.event=w};
 if(w==resume_link_attempt)return 1;
 if(!vn_resume_observe(index,&o)||!o.snapshot_valid||!ri_same(&o.expected,&o.first)||!ri_same(&o.first,&o.second)||o.first.flags!=o.shell_flags||!(o.first.flags&1u))return 0;
 if(!own_thread()||state!=5||!resident_owned()||!__atomic_load_n(&admin_enabled,__ATOMIC_ACQUIRE)||vt_sleep_event()!=w||vt_sleep_live()||!vt_sleep_inspect())return 0;
 resume_link_attempt=w;
 int rc=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);
 if(rc){native_uncertain=1;return -1;}
 return vt_sleep_event()==w&&resident_owned()?1:-1;
}
