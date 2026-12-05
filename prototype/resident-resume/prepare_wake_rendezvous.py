"""Core25 candidate: preserve paused owner rendezvous and record exact early exit.
No new imports, no relaxed identity, no change to probe65 driver sequence.
"""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b412';p=r/'4b413';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b412','4b413'))
f=p/'kernel_probe.inc'
edit(f,'static unsigned preflight_stage,preflight_owner,preflight_mail,preflight_samples;','''static unsigned preflight_stage,preflight_owner,preflight_mail,preflight_samples;
static unsigned preflight_exit,preflight_old,preflight_first,preflight_command,preflight_stop,preflight_phase;
static uint32_t probe_calls,probe_first_event,probe_last_rc,probe_last_owner;''')
edit(f,'if(!caller()||!pid||!u||cap!=sizeof zero){rc=EACCES;goto end;}','''if(!caller()||!pid||!u||cap!=sizeof zero){rc=EACCES;goto end;}
 if(!get(&probe_calls))set(&probe_first_event,vt_sleep_event());
 set(&probe_calls,get(&probe_calls)+1u);set(&probe_last_owner,owner_mask());''')
edit(f,'end:EXIT_SYSCALL(s);return rc;','end:set(&probe_last_rc,(uint32_t)rc);EXIT_SYSCALL(s);return rc;')
edit(f,'preflight_stage=1;preflight_samples=0;resume_link_result=0;sleep_retire_wait();uint32_t w=vt_sleep_event();','''preflight_stage=1;preflight_samples=0;resume_link_result=0;preflight_exit=0;preflight_old=old;preflight_first=vt_sleep_event();
 sleep_retire_wait();uint32_t w=vt_sleep_event();''')
edit(f,'if(w<=old||w>0x7ffffffau||(w&3u)!=2u)goto done;\n for(unsigned i=0;i<30;i++){','''if(w<=old||w>0x7ffffffau||(w&3u)!=2u){preflight_exit=1;goto done;}
 for(unsigned i=0;i<100;i++){''')
edit(f,'if(vpin_exit_observed()||get(&ui_stop_epoch)||get(&command)!=DC_ARM)goto done;','''preflight_owner=owner_mask();preflight_command=get(&command);preflight_stop=get(&ui_stop_epoch);preflight_phase=get(&phase);
  if(vpin_exit_observed()){preflight_exit=2;goto done;}
  if(get(&ui_stop_epoch)){preflight_exit=3;goto done;}
  if(get(&command)!=DC_ARM){preflight_exit=4;goto done;}''')
edit(f,'if(w<=old||w>0x7ffffffau||(w&3u)!=2u)goto done;\n   continue;','if(w<=old||w>0x7ffffffau||(w&3u)!=2u){preflight_exit=5;goto done;}\n   continue;')
edit(f,'if(settled==SM_REJECT){preflight_stage=8;','if(settled==SM_REJECT){preflight_exit=6;preflight_stage=8;')
edit(f,'if(!virt||!repair_owner()||!rt_drained(&route_mail)||get(&service_busy))goto done;','if(!virt||!repair_owner()||!rt_drained(&route_mail)||get(&service_busy)){preflight_exit=7;goto done;}')
edit(f,'preflight_stage=3;if(!native_observation(w,0))goto done;','preflight_stage=3;if(!native_observation(w,0)){preflight_exit=8;goto done;}')
edit(f,'done:\n (void)cleanup_log("resume_preflight_stage",preflight_stage);','''done:
 /* Terminal generation is published before log/cleanup; pending callers
  * must not race a failed worker into a second recovery attempt. */
 set(&retry_wake_finished,w);
 (void)cleanup_log("resume_preflight_exit",preflight_exit);(void)cleanup_log("resume_preflight_old",preflight_old);(void)cleanup_log("resume_preflight_first",preflight_first);
 (void)cleanup_log("resume_preflight_command",preflight_command);(void)cleanup_log("resume_preflight_stop",preflight_stop);(void)cleanup_log("resume_preflight_phase",preflight_phase);
 (void)cleanup_log("resume_probe_calls",get(&probe_calls));(void)cleanup_log("resume_probe_first_event",get(&probe_first_event));(void)cleanup_log("resume_probe_last_rc",get(&probe_last_rc));(void)cleanup_log("resume_probe_last_owner",get(&probe_last_owner));
 (void)cleanup_log("resume_preflight_stage",preflight_stage);''')
f=p/'entry.c'
edit(f,'static int probe_session_wake=-1,probe_attempted_wake=-1;','''#include "../resident-resume/wake_rendezvous.h"
static void record_only(unsigned,uint32_t);
static int probe_session_wake=-1,probe_attempted_wake=-1;''')
start=''' if(probe_attempted_wake==r)return 1;
 probe_attempted_wake=r;
 for(unsigned i=0;i<140;i++){
  if(vtWakeGate()!=r)break;
  int rc=vtResumeProbe(resume_scratch,sizeof resume_scratch);
  if(!rc){probe_session_wake=r;return 2;} /* Native and route checks completed. */
  if(rc!=EAGAIN)break;
  if(vtBackgroundShouldStop()==1)break;
  sceKernelDelayThread(100000);
 }
 return 1; /* Preserve existing retirement until actual commit is wired. */'''
edit(f,start,''' if(probe_attempted_wake==r)return 1;
 record_only(133,(uint32_t)r);
 uint64_t begin=sceKernelGetSystemTimeWide();int last=EAGAIN;
 for(;;){
  int g=vtWakeGate(),stop=vtBackgroundShouldStop()==1;
  uint64_t at=sceKernelGetSystemTimeWide();int expired=at<begin||at-begin>=45000000u;
  unsigned a=wrv_decide(r,g,EAGAIN,stop,expired);
  if(a==WRV_FAIL){record_only(134,expired?1u:stop?2u:3u);break;}
  if(a==WRV_REBASE){r=g;record_only(135,(uint32_t)r);continue;}
  if(g!=r){sceKernelDelayThread(100000);continue;}
  int rc=vtResumeProbe(resume_scratch,sizeof resume_scratch);last=rc;
  /* A claimed lease must be handled even if a new wake races the
   * return: its mutation checks revoke it, and Done releases it. */
  if(!rc){probe_attempted_wake=r;probe_session_wake=r;record_only(136,(uint32_t)r);return 2;}
  g=vtWakeGate();a=wrv_decide(r,g,rc,vtBackgroundShouldStop()==1,0);
  if(a==WRV_REBASE){r=g;record_only(135,(uint32_t)r);continue;}
  if(a==WRV_FAIL){record_only(137,(uint32_t)rc);break;}
  sceKernelDelayThread(100000);
 }
 record_only(138,(uint32_t)last);probe_attempted_wake=r;return 1;''')
edit(f,'static void report(unsigned stage,uint32_t v){\n if(!stage)return;\n ++seq;events[(seq-1)%DIAG_RING]=(ExitEvent){seq,stage,v,sceKernelGetSystemTimeWide()};','''static void record_only(unsigned stage,uint32_t v){
 if(!stage)return;
 ++seq;events[(seq-1)%DIAG_RING]=(ExitEvent){seq,stage,v,sceKernelGetSystemTimeWide()};
}
static void report(unsigned stage,uint32_t v){
 if(!stage)return;
 record_only(stage,v);''')
print('WAKE_RENDEZVOUS_GENERATED')
