"""4b40a: route wake through existing offline retirement and retry.

No in-place transport probe grant. Keep the normal live generation closed
until retirement, independent readback, and existing same-owner rearm.
"""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b409';p=r/'4b40a';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
# Keep the three existing ABI exports for the paired child, but remove
# transport inspection authorization altogether in the shared retry build.
(p/'kernel_probe.inc').write_text('''#include "../resident-resume/settle_mail.h"
static uint32_t retry_wake_finished;
extern int vpin_exit_observed(void);
int vtResumeProbeIo(uint32_t w){(void)w;return -ESTALE;}
int vtResumeProbeDone(uint32_t w,unsigned c,unsigned h){(void)w;(void)c;(void)h;return ESTALE;}
int vtResumeProbe(void *u,uint32_t cap){
 int s;ENTER_SYSCALL(s);int rc=EACCES;
 if(caller()&&pid&&u&&cap==sizeof zero){
  uint32_t w=vt_sleep_event();
  rc=get(&retry_wake_finished)==w||get(&ui_stop_epoch)||get(&stop_req)?ESTALE:EAGAIN;
 }
 EXIT_SYSCALL(s);return rc;
}
/* During suspend, process/thread queries can fail. Do NOT use them as
 * a loop exit condition before Shell confirms this exact wake is ready.
 * The ordinary payload gate remains closed throughout this wait. */
static void resume_to_offline(uint32_t old){
 sleep_retire_wait();
 uint32_t w=vt_sleep_event();int pin_rc=ESTALE;unsigned settled=SM_READY;
 for(unsigned i=0;i<30;i++){
  if(w!=vt_sleep_event()||!vt_sleep_inspect()||vpin_exit_observed()||get(&ui_stop_epoch)||get(&command)!=DC_ARM)break;
  pin_rc=vpin_check(pid);
  if(!pin_rc&&!get(&service_busy)&&rm_state(&route_mail.retire)==RM_IDLE){
   settled=sm_settle(&route_mail.live,old,w,p.plan.owner,virt,0);
   if(settled==SM_CANCELLED)sleep_cancel_word=w;
   if(settled==SM_REJECT||rt_drained(&route_mail))break;
  }
  ksceKernelDelayThread(100000);
 }
 (void)cleanup_log("shared_retry_wake",w);
 (void)cleanup_log("shared_retry_ready",vt_sleep_inspect());
 (void)cleanup_log("shared_retry_pin",pin_rc);
 (void)cleanup_log("shared_retry_exit",vpin_exit_observed());
 (void)cleanup_log("shared_retry_mail",settled);
}
''')
edit(g/'kernel.c','resume_probe(initial_event);','resume_to_offline(initial_event);')
edit(g/'kernel.c',' /* Only a live, fully bound session explicitly stopped before drain.',''' /* Publish only after the worker has classified the wake. The main
  * thread may now close transports and enter the original finish path. */
 if(sleep_event)set(&retry_wake_finished,sleep_event);
 /* Only a live, fully bound session explicitly stopped before drain.''')
# If the firmware itself already made the retained descriptor idle,
# do not raise it just to tear it down again. Only exact independent
# native+Shell agreement permits this additional cleanup classification.
edit(p/'wake_relink.h','WL_SAMPLE_TIMEOUT };','WL_SAMPLE_TIMEOUT, WL_ALREADY_DOWN };')
edit(p/'sleep_retire.h','#include "../4b3fe/wake_relink.h"','#include "wake_relink.h"')
edit(p/'sleep_retire.h','(link==WL_HEALTHY||link==WL_SENT)','(link==WL_HEALTHY||link==WL_SENT||link==WL_ALREADY_DOWN)')
edit(g/'native.c',' unsigned action=wl_decide(w,o,wake_link_attempt,1,a.flags,b.flags,f);',''' if(a.flags==b.flags&&a.flags==f&&vi_down_verified(initial_if.flags,a.flags)&&
    resident_owned()&&vt_sleep_inspect()&&vt_sleep_event()==w)return WL_ALREADY_DOWN;
 unsigned action=wl_decide(w,o,wake_link_attempt,1,a.flags,b.flags,f);''')
# No mutation authority is inferred from DOWN alone. Route operations in
# DC_QUIET still require exact alias/index/MAC, matching baseline, and
# original installed route or verified fallback. Setup/live still need UP.
edit(g/'vita_dynamic_alias.c','static int route_guard(void *v,const HRSpec *s,int quiet){DAVita *a=v;uint32_t fl=0;return owner(a,quiet)&&(s==&a->route.spec||rb_owns(&a->routes,s))&&s->own==a->route.spec.own&&s->owner==a->route.spec.owner&&fresh(a,1)==s->virt&&!flags(a,"other0",&fl)&&(fl&0x41)==0x41&&address(a)==1;}','''static int route_guard(void *v,const HRSpec *s,int quiet){
 DAVita *a=v;uint32_t fl=0;
 if(!owner(a,quiet)||!(s==&a->route.spec||rb_owns(&a->routes,s))||s->own!=a->route.spec.own||s->owner!=a->route.spec.owner||fresh(a,1)!=s->virt||flags(a,"other0",&fl)||address(a)!=1)return 0;
 if((fl&0x41)==0x41)return 1;
 return quiet&&vtDynamicPhase()==DC_QUIET&&vi_down_verified(a->initial_flags,fl)&&owner(a,1);
}''')
edit(p/'entry.c','  if(vtBackgroundShouldStop())break;','  if(vtBackgroundShouldStop()==1)break;')
# No active socket grant in this candidate: reuse the original admission
# wrapper. Keep thread and cleanup generation protections unchanged.
shutil.copy2(r/'4b3fc/io_wrap.c',p/'io_wrap.c')
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b409','4b40a'))
# Link the modified alias implementation, not the old helper object.
edit(p/'build-helper.sh','"$core/build-arm/vita_dynamic_alias.o"','"$p/build-arm/vita_dynamic_alias.o"')
print('SHARED_WIFI_RETRY_CANDIDATE_GENERATED')
