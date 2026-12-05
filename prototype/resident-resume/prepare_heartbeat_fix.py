"""Derive an isolated shadow candidate. No device writes or owner renewal."""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent
b=r/'4b407';p=r/'4b408';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
# Preserve the first candidate's exact source; only the new generated
# files include the revised probe implementation.
edit(g/'kernel.c','   if(announced&&!draining&&!get(&ui_stop_epoch)&&get(&command)==DC_ARM)resume_probe(sleep_event);\n   sleep_event=vt_sleep_event();\n','')
edit(g/'kernel.c',' if(!sleep_seen&&!vt_sleep_live()){\n  sleep_event=vt_sleep_event();',''' if(!vt_sleep_live()){
  sleep_event=vt_sleep_event();
  /* Cover both loop-boundary and interrupted dw_step/heartbeat paths.
   * Stop wins; never re-enter a dead native owner. */
  if(announced&&!draining&&!get(&ui_stop_epoch)&&get(&command)==DC_ARM)resume_probe(sleep_event);
  sleep_event=vt_sleep_event();''')
edit(g/'kernel.c','  if(get(&command)==DC_STOP||!current())break;','  if(!vt_sleep_live())continue;\n  if(get(&command)==DC_STOP||!current())break;')
edit(g/'kernel.c','static int heartbeat(uint32_t n){if(!vt_sleep_live())return ESTALE;if(!caller()||!pid||vpin_check(pid)||get(&stop_req)||!n||n!=get(&beat_seq)+1u||!current())return ESTALE;','''static int heartbeat(uint32_t n){
 if(!caller()||!pid||vpin_check(pid)||get(&stop_req)||!n||n!=get(&beat_seq)+1u)return ESTALE;
 if(!vt_sleep_live())return EAGAIN;
 if(!current())return ESTALE;
 if(!vt_sleep_live())return EAGAIN;
 ''')
edit(g/'worker.c','if(!guard(NULL,plan.owner)){(void)dw_stop();return ESTALE;}int rc=vn_step();','if(!guard(NULL,plan.owner)){if(!vt_sleep_live())return EAGAIN;(void)dw_stop();return ESTALE;}int rc=vn_step();')
# Avoid destructive stop on a failed pre-pump guard; actual ambiguous
# operations still take the original fail-closed retirement path.
edit(g/'native.c','if(!guard(NULL,route_owner)){(void)vn_stop();return EIO;}int rc=vl_step();','if(!guard(NULL,route_owner)){if(!vt_sleep_live())return EAGAIN;(void)vn_stop();return EIO;}int rc=vl_step();')
# Collect numerical evidence before any eligibility exit, including when
# the native driver was already inactive. Do not open a broader IO gate.
s=(r/'resident-resume/kernel_probe.inc').read_text()
s=s.replace(' uint32_t w=vt_sleep_event();\n if(w<event',' uint32_t w=vt_sleep_event();\n (void)cleanup_log("resume_enter_event",w);(void)cleanup_log("resume_enter_phase",get(&phase));(void)cleanup_log("resume_enter_command",get(&command));\n if(w<event',1)
s=s.replace(' if(!req)return;',' if(!req){(void)cleanup_log("resume_refresh_unavailable",1);return;}',1)
s=s.replace(' vt_sleep_refresh_end(req);\n if(!obs.snapshot_valid',' vt_sleep_refresh_end(req);\n (void)cleanup_log("resume_snapshot_valid",obs.snapshot_valid);(void)cleanup_log("resume_snapshot_shell",obs.shell_flags);(void)cleanup_log("resume_snapshot_native",obs.first.flags);\n if(!obs.snapshot_valid',1)
s=s.replace(' if(w<event||!probe_eligible()||!vt_sleep_inspect()||!virt||!rt_drained(&route_mail)||get(&service_busy))return;',' if(w<event||!probe_eligible()||!vt_sleep_inspect()||!virt||!rt_drained(&route_mail)||get(&service_busy)){(void)cleanup_log("resume_probe_blocked",1);return;}')
(p/'kernel_probe.inc').write_text(s)
edit(g/'kernel.c','#include "../resident-resume/kernel_probe.inc"','#include "kernel_probe.inc"')
for name in ('build-arm.sh','link-arm.sh','relink-child.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b407','4b408'))
helper=r/'4b3fb'
shutil.copy2(helper/'helper.c',p/'helper.c')
shutil.copy2(helper/'entry.h',p/'entry.h')
edit(p/'helper.c','#include <errno.h>','#include <errno.h>\n#include "../resident-resume/pause_heartbeat.h"')
edit(p/'helper.c','extern int vtWakeGate(void);','extern int vtWakeGate(void);\nstatic int session_event=-1;')
edit(p/'helper.c','static int start(const uint8_t *b,uint32_t n){if(vtWakeGate()<0)return EAGAIN;','static int start(const uint8_t *b,uint32_t n){int event=vtWakeGate();if(event<0)return EAGAIN;')
edit(p/'helper.c','started=1;resume_pending=0;return 0;','started=1;session_event=event;resume_pending=0;return 0;')
edit(p/'helper.c',' if(beats==UINT32_MAX||vtDynamicHeartbeat(++beats))return fail_tick(2,ESTALE);\n if(service())return fail_tick(3,EIO);',''' int g=vtWakeGate();if(ph_changed(g,session_event))return PH_TICK_PAUSED;
 if(g<0||beats==UINT32_MAX)return fail_tick(2,ESTALE);
 int hb=vtDynamicHeartbeat(beats+1u);
 if(!hb)beats++;
 int result=ph_result(g,vtWakeGate(),session_event,hb);
 if(result==PH_PAUSE)return PH_TICK_PAUSED;
 if(result!=PH_OK)return fail_tick(2,ESTALE);
 int svc=service();if(ph_changed(vtWakeGate(),session_event))return PH_TICK_PAUSED;
 if(svc)return fail_tick(3,EIO);''')
edit(p/'helper.c','static int step(void){if(!pump_init||stopped(NULL))return U_ERR;if(vtDynamicPhase()==DC_FROZEN)return 0;int rc=u_step(&pump,now());if(rc)error(EIO);return rc;}','''static int step(void){
 if(ph_changed(vtWakeGate(),session_event))return PH_TICK_PAUSED;
 if(!pump_init||stopped(NULL))return U_ERR;
 if(vtDynamicPhase()==DC_FROZEN)return 0;
 int rc=u_step(&pump,now());
 /* The pump can be faulted if a syscall crossed sleep. Shadow probe
  * may inspect surviving transports; it will NEVER commit that pump. */
 if(ph_changed(vtWakeGate(),session_event))return PH_TICK_PAUSED;
 if(rc)error(EIO);
 return rc;
}''')
(p/'build-helper.sh').write_text((helper/'build-helper.sh').read_text().replace('p=prototype/4b3fb','p=prototype/4b408'))
edit(p/'entry.c','static int probe_session_wake=-1;','static int probe_session_wake=-1,probe_attempted_wake=-1;\nunsigned vt_session_wake_pending(void){int r=vtWakeGate();return r==-EAGAIN||(r>=0&&r!=session_wake&&r!=probe_attempted_wake);}')
edit(p/'entry.c',' if(r<0||r==session_wake)return r<0;',' if(r<0||r==session_wake)return r<0;\n if(probe_attempted_wake==r)return 1;\n probe_attempted_wake=r;')
print('HEARTBEAT_PAUSE_CANDIDATE_GENERATED')
