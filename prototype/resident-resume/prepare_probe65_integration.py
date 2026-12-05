"""Separate candidate 4b412; retain core23 artifacts, ABI and transport."""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b411';p=r/'4b412';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b411','4b412'))
f=g/'vita_dynamic_alias.c'
edit(f,'#include "../4b31a/mask-read.h"','#include "../4b31a/mask-read.h"\n#include "../../native-sleep-isolated/wake_identity.h"\n#include "../../resident-resume/rearm_sequence.h"')
edit(f,'?final_index(&a->before','?wake_final_index(&a->before')
edit(f,'if((fl&0x41u)==0x41u&&!((fl^a->initial_flags)&~VI_OPERATIONAL))return RP_EXACT;','if(rs_flags(a->initial_flags,fl)==RS_RUNNING)return RP_EXACT;')
edit(f,' return rp_reconcile(&o,a->routes.count);',''' /* Restore admin UP before classifying any peer routes. The paused
  * native worker independently observes UP and sends link-up. Do not
  * confuse the transitional UP-only state with a missing alias. */
 uint32_t fl=0;
 int lease=retain_lease(&c),identity=lease&&fresh(a,1)==a->route.spec.virt;
 int alias_ok=identity&&address(a)==1&&broadcast_ok(a);
 int underlay=alias_ok&&!vt_host_route_underlay(&a->route);
 unsigned state=underlay&&!flags(a,"other0",&fl)?rs_flags(a->initial_flags,fl):RS_UNKNOWN;
 unsigned action=rs_action(state,lease,identity,alias_ok,underlay);
 if(action==RS_ENABLE)return retain_enable(&c)?RP_WAIT:RP_FAILED;
 if(action==RS_WAIT)return retain_lease(&c)?RP_WAIT:RP_FAILED;
 if(action!=RS_ROUTES||!retain_lease(&c))return RP_FAILED;
 return rp_reconcile(&o,a->routes.count);''')
f=p/'native_probe.inc'
edit(f,'static unsigned resume_native_stage,resume_native_read,resume_native_reason,resume_native_flags;','static unsigned resume_native_stage,resume_native_read,resume_native_reason,resume_native_flags;\nstatic uint32_t resume_link_attempt;')
with f.open('a') as h:h.write('''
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
''')
f=p/'kernel_probe.inc'
edit(f,'extern unsigned vn_resume_detail(unsigned);','extern unsigned vn_resume_detail(unsigned);\nextern int vn_resume_link(uint32_t,unsigned);\nstatic int resume_link_result;')
edit(f,'preflight_stage=1;preflight_samples=0;sleep_retire_wait();uint32_t w=vt_sleep_event();','preflight_stage=1;preflight_samples=0;resume_link_result=0;sleep_retire_wait();uint32_t w=vt_sleep_event();')
edit(f,'if(w!=vt_sleep_event()||!vt_sleep_inspect()||vpin_exit_observed()||get(&ui_stop_epoch)||get(&command)!=DC_ARM)goto done;','''if(vpin_exit_observed()||get(&ui_stop_epoch)||get(&command)!=DC_ARM)goto done;
  /* Multiple power notifications may replace a READY epoch before
   * any repair lease is issued. Re-sample the latest ready generation. */
  if(w!=vt_sleep_event()||!vt_sleep_inspect()){
   sleep_retire_wait();w=vt_sleep_event();set(&commit_event,w);
   if(w<=old||w>0x7ffffffau||(w&3u)!=2u)goto done;
   continue;
  }''')
edit(f,'if(settled==SM_REJECT)goto done;','if(settled==SM_REJECT){preflight_stage=8;preflight_mail=rm_state(&route_mail.live)|(rm_state(&route_mail.retire)<<8);goto done;}')
edit(f,' for(unsigned i=0;i<200;i++){\n  uint32_t state=rl_load(&repair_word);',' uint32_t link_sample=0;unsigned link_sample_tick=0;\n for(unsigned i=0;i<200;i++){\n  uint32_t state=rl_load(&repair_word);')
edit(f,'if(w!=vt_sleep_event()||!repair_owner())break;\n  ksceKernelDelayThread(100000);','''if(w!=vt_sleep_event()||!repair_owner()||!repair_time())break;
  if(!resume_link_result&&state==rl_word(w,RL_CLAIMED)){
   /* Reporter needs a sustained request across its 1s polling interval
    * and three-sample settle. Refresh the bounded window, not each poll. */
   if(link_sample&&i-link_sample_tick>=50){vt_sleep_refresh_end(link_sample);link_sample=0;}
   if(!link_sample){link_sample=vt_sleep_refresh_begin();link_sample_tick=i;}
   if(link_sample&&repair_live(w))resume_link_result=vn_resume_link(w,virt);
   if(resume_link_result){vt_sleep_refresh_end(link_sample);link_sample=0;if(resume_link_result<0)break;}
  }
  ksceKernelDelayThread(100000);''')
edit(f,' (void)rl_move(&repair_word,w,RL_OFFERED,RL_REVOKED);',' if(link_sample)vt_sleep_refresh_end(link_sample);\n (void)rl_move(&repair_word,w,RL_OFFERED,RL_REVOKED);')
edit(f,'if(rl_load(&repair_word)==rl_word(w,RL_VERIFIED))result=native_observation(w,1);','if(rl_load(&repair_word)==rl_word(w,RL_VERIFIED)&&resume_link_result>=0)result=native_observation(w,1);')
edit(f,'(void)cleanup_log("resume_repair_lease",get(&repair_word));','(void)cleanup_log("resume_link_result",resume_link_result);(void)cleanup_log("resume_repair_lease",get(&repair_word));')
f=p/'helper.c'
edit(f,'for(unsigned i=0;i<20;i++){\n   rc=da_resume_retained','''/* Fresh control socket, not the pre-suspend socket. This helper is
   * the sole owner; the transport pump remains paused. */
  int fresh=sceNetSyscallSocket("vtd_resume_alias",SCE_NET_AF_INET,SCE_NET_SOCK_DGRAM,0);
  if(fresh<0||!authorized(w)){if(fresh>=0&&authorized(w))sceNetSyscallClose(fresh);goto resume_done;}
  if(!authorized(w))goto resume_done;
  if(fd>=0&&fd!=fresh&&sceNetSyscallClose(fd)){if(authorized(w))sceNetSyscallClose(fresh);goto resume_done;}
  if(!authorized(w))goto resume_done;
  fd=alias.fd=fresh;
  for(unsigned i=0;i<140&&authorized(w);i++){
   rc=da_resume_retained''')
edit(f,' (void)vtResumeProbeDone(w,rc,0);','resume_done:\n (void)vtResumeProbeDone(w,rc,0);')
# entry keeps its 14s pre-lease wait; helper wait is within existing
# 20s kernel lease. No new exports or changes to Rust transport ABI.
print('PROBE65_INTEGRATION_GENERATED')
