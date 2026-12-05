"""4b409: drain old read-only requests; preserve precise reason codes.
No owner renewal, route writes, or automatic deployment."""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b408';p=r/'4b409';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
f=p/'kernel_probe.inc'
edit(f,'#include "../resident-resume/probe_barrier.h"','#include "../resident-resume/probe_barrier.h"\n#include "../resident-resume/settle_mail.h"')
edit(f,'static void resume_probe_body(uint32_t event){','''static unsigned resume_blockers(uint32_t old,uint32_t w){
 unsigned mask=0;
 if(w<=old||(w&3u)!=2u||w!=vt_sleep_event())mask|=SB_EVENT;
 if(get(&phase)!=DC_ACTIVE)mask|=SB_PHASE;
 if(get(&stop_req)||get(&ui_stop_epoch))mask|=SB_STOP;
 if(get(&command)!=DC_ARM)mask|=SB_COMMAND;
 if(vpin_check(pid))mask|=SB_PIN;
 if(get(&retiring))mask|=SB_RETIRING;
 if(!vt_sleep_inspect())mask|=SB_READY;
 if(!virt)mask|=SB_INTERFACE;
 if(rm_state(&route_mail.live)!=RM_IDLE)mask|=SB_LIVE;
 if(rm_state(&route_mail.retire)!=RM_IDLE)mask|=SB_RETIRE;
 if(get(&service_busy))mask|=SB_BUSY;
 return mask;
}
static void resume_probe_body(uint32_t old){''')
edit(f,' if(w<event||!probe_eligible()||!vt_sleep_inspect()||!virt||!rt_drained(&route_mail)||get(&service_busy)){(void)cleanup_log("resume_probe_blocked",1);return;}',''' unsigned first_mask=resume_blockers(old,w),mask=first_mask,settled=SM_READY;
 (void)cleanup_log("resume_blockers_initial",first_mask);
 (void)cleanup_log("resume_live_initial",rm_state(&route_mail.live));
 (void)cleanup_log("resume_service_initial",get(&service_busy));
 /* The active producer has stopped posting. Wait for a claimed query to
  * return; never recycle its scratch or reset a BUSY/DEAD mailbox. */
 for(unsigned i=0;i<30&&sm_waitable(mask);i++){
  if(!(mask&(SB_READY|SB_BUSY))){
   settled=sm_settle(&route_mail.live,old,w,p.plan.owner,virt,0);
   if(settled==SM_CANCELLED)sleep_cancel_word=w;
   if(settled==SM_REJECT)break;
  }
  ksceKernelDelayThread(100000);mask=resume_blockers(old,w);
 }
 (void)cleanup_log("resume_mail_settle",settled);
 (void)cleanup_log("resume_blockers_final",mask);
 if(mask){(void)cleanup_log("resume_probe_blocked",mask);return;}''')
edit(f,'static void resume_probe(uint32_t event){\n resume_probe_body(event);','static void resume_probe(uint32_t old){\n resume_probe_body(old);')
# Tell the waiting child when there is no probe rather than silently
# burning its entire retry budget. An invalidated generation stays closed.
edit(f,' if(!vt_sleep_inspect()||vt_sleep_live()||!probe_eligible()||!rt_drained(&route_mail))goto end;',''' if(get(&probe_finished)==w){rc=ESTALE;goto end;}
 if(!vt_sleep_inspect()||vt_sleep_live()||!probe_eligible()||!rt_drained(&route_mail))goto end;''')
edit(f,' if(probe_window(w)){rc=0;goto end;}\n if(__atomic_exchange_n(&service_busy,1,__ATOMIC_ACQ_REL))goto end;',''' if(probe_window(w)){rc=0;goto end;}
 /* Idle polling must not manufacture a busy service at the very point
  * the producer is checking for quiescence. The CAS still arbitrates
  * cancellation versus claim after acquiring the scratch lock. */
 if(pb_load(&probe_word)!=pb_word(w,PB_POSTED))goto end;
 if(__atomic_exchange_n(&service_busy,1,__ATOMIC_ACQ_REL))goto end;''')
edit(g/'kernel.c','resume_probe(sleep_event);','resume_probe(initial_event);')
# Capture the native rejection stage rather than lumping all causes into
# snapshot_valid=0. Independent read-only native proof remains mandatory.
f=p/'native_probe.inc';s=(r/'resident-resume/native_probe.inc').read_text()
s=s.replace('int vn_resume_observe(unsigned index,ResumeObservation *o){','static unsigned resume_native_stage;\nunsigned vn_resume_stage(void){return resume_native_stage;}\nint vn_resume_observe(unsigned index,ResumeObservation *o){\n resume_native_stage=1;')
s=s.replace(' uint32_t w=0,owner=0,f=0,w2=0,o2=0,f2=0;',' resume_native_stage=2;\n uint32_t w=0,owner=0,f=0,w2=0,o2=0,f2=0;')
s=s.replace(' if(!vt_sleep_relink_sample(&w,&owner,&f)||w!=o->event||\n    resident_read(&o->first,0,&x)||resident_read(&o->second,0,&y)||!x.valid||!y.valid||\n    !vt_sleep_relink_sample(&w2,&o2,&f2)||w!=w2||owner!=o2||f!=f2||\n    !ri_same(&initial_if,&active_if)||o->first.index!=index||native_uncertain)return 0;',''' if(!vt_sleep_relink_sample(&w,&owner,&f)||w!=o->event)return 0;
 o->shell_flags=f;resume_native_stage=3;
 if(resident_read(&o->first,0,&x)||resident_read(&o->second,0,&y)||!x.valid||!y.valid)return 0;
 resume_native_stage=4;
 if(!vt_sleep_relink_sample(&w2,&o2,&f2)||w!=w2||owner!=o2||f!=f2)return 0;
 resume_native_stage=5;
 if(!ri_same(&initial_if,&active_if)||o->first.index!=index||native_uncertain)return 0;''')
s=s.replace('o->snapshot_valid=1;return 1;','o->snapshot_valid=1;resume_native_stage=6;return 1;')
f.write_text(s)
edit(g/'native.c','#include "../resident-resume/native_probe.inc"','#include "native_probe.inc"')
edit(p/'kernel_probe.inc','extern int vn_resume_observe(unsigned,ResumeObservation *);','extern int vn_resume_observe(unsigned,ResumeObservation *);\nextern unsigned vn_resume_stage(void);')
edit(p/'kernel_probe.inc',' (void)cleanup_log("resume_snapshot_valid",obs.snapshot_valid);',' (void)cleanup_log("resume_native_stage",vn_resume_stage());\n (void)cleanup_log("resume_snapshot_valid",obs.snapshot_valid);')
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b408','4b409'))
print('WAKE_SETTLE_CANDIDATE_GENERATED')
