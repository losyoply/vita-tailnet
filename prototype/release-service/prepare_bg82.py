"""Repeated active-suspend candidate, derived from immutable BG81.
Three sessions / two physical wakes for finite acceptance. The kernel and
user recovery loops share the session limit and generation-bound markers.
No underlay rebase, no change to actual packet/ACL/allocator safety checks.
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg82';g.mkdir(exist_ok=True)
for f in (p/'generated-bg81').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-81.txt','-82.txt'),('VT81-','VT82-'),('0x81,','0x82,'),('vt_attach_bg81.skprx','vt_attach_bg82.skprx'),('vt_event_bg81.suprx','vt_event_bg82.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('pilot70-wire.h','#include <string.h>','#include <string.h>\n#include "../../release-service/wake82-ticket.h"')
edit('pilot70-kernel.h','p70_session!=1||p69_open','p70_session>=W82_TEST_SESSIONS||p69_open')
edit('pilot70-kernel.h','else if(session==1&&!p81_unsafe&&!np_kernel_io())','else if(session<W82_TEST_SESSIONS&&!p81_unsafe&&!np_kernel_io())')
edit('pilot70-kernel.h','i<18000&&np_kernel_io()','i<60000&&np_kernel_io()')
x=g/'native-local.h';t=x.read_text();a=t.index(' if(success){\n  /* First worker');b=t.index(' record(fd,"rounds_completed"',a)
t=t[:a]+''' if(success){
  success=0;
  for(unsigned session=1;session<=W82_TEST_SESSIONS;session++){
   int completed_session=pilot69_worker(&q,rx,ev,deq,session);
   if(session==W82_TEST_SESSIONS){success=completed_session;break;}
   uint32_t prior=np_epoch,wake=0;char rearm[96],resume[96];
   if(!p81_retired||p81_unsafe||!record(fd,"active_native_retired",session))goto done;
   for(unsigned i=0;i<6000;i++){if(marker_present(STOP_GATE,STOP_VALUE))goto done;uint32_t e=np_kernel_event();if(np_real_wake(prior,e)){wake=e;break;}ksceKernelDelayThread(100000);}
   if(!wake||!w82_gate(rearm,REARM_GATE,wake)||!w82_gate(resume,RESUME_GATE,wake)||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||desc[D_RX]!=rx||desc[D_DEQ]!=deq)goto done;
   if(!record(fd,"active_wake",wake)||!record(fd,"retained_descriptor",session))goto done;
   int armed=0;for(unsigned i=0;i<6000&&np_kernel_event()==wake;i++){if(marker_present(STOP_GATE,STOP_VALUE))goto done;if(marker_present(rearm,REARM_VALUE)){armed=1;break;}ksceKernelDelayThread(100000);}
   if(!armed||np_kernel_event()!=wake||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||p81_unsafe)goto done;
   stop_baseline=__atomic_load_n(&events[1],__ATOMIC_ACQUIRE);np_kernel_set_epoch(wake);
   if(!owned(cont,a,f,mac))goto done;
   int link=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);
   if(!record(fd,"wake_link_rc",link)||link||!record(fd,"wake_link_ready",session)||!wait_marker(resume,RESUME_VALUE)||!np_kernel_io())goto done;
  }
 }
'''+t[b:];x.write_text(t)
# Wait for exact generation-specific evidence, not the first identical log
# line from the preceding wake. Existing diagnostic log cap is sufficient
# for three sessions; long-lived production will use bounded IPC snapshots.
edit('local-launcher.h','static int read_detail(SceUID fd,','static int wait_session_io(const char *key,unsigned session,unsigned ticks){char b[64];b[0]=\'\\n\';unsigned n=field(b+1,key,session);b[n+1]=0;return wait_io(b,ticks,0);}\nstatic int read_detail(SceUID fd,')
edit('pilot70-user.h','if(supervisor.session>1&&f->received==M78_TEST_ROUNDS)','if(supervisor.session==W82_TEST_SESSIONS&&f->received==M78_TEST_ROUNDS)')
edit('pilot70-user.h','if(supervisor.session==1){unsigned ready=1;','if(supervisor.session<W82_TEST_SESSIONS){unsigned ready=1;')
edit('pilot70-user.h','record(pilot_log,"active_sleep_ready",1);','record(pilot_log,"active_sleep_ready",supervisor.session);')
edit('pilot70-user.h','if(supervisor.session==1&&pilot_armed&&nap.event&&nap.event()!=0)','if(supervisor.session<W82_TEST_SESSIONS&&pilot_armed&&nap.event&&nap.event()!=(int)supervisor.native_epoch)')
edit('pilot70-user.h','../../release-service/active81-recovery.h','../../release-service/active82-recovery.h')
t=(p.parent/'release-service/active81-recovery.h').read_text();t=t.replace('active81_recover','active82_recover').replace('supervisor.session!=1','supervisor.session>=W82_TEST_SESSIONS').replace('int wake=-1,gate=-1,s=-1;unsigned native_retired=0;','int wake=-1,gate=-1,s=-1;unsigned native_retired=0;char rearm[96],resume[96];unsigned retiring=supervisor.session;').replace('pilot_token.shell,1,1','pilot_token.shell,retiring,1').replace('if(wake<0||!wait_io("\\nretained_descriptor=0x00000001\\n",100,0))goto fail;','if(wake<0||!w82_gate(rearm,REARM_GATE,wake)||!w82_gate(resume,RESUME_GATE,wake)||!wait_session_io("retained_descriptor",retiring,100))goto fail;').replace('marker(fd,REARM_GATE,REARM_VALUE)||!wait_io("\\nwake_link_ready=0x00000001\\n",100,0)','marker(fd,rearm,REARM_VALUE)||!wait_session_io("wake_link_ready",retiring,100)').replace('gate,2,1','gate,retiring+1,1').replace('peer_passes=pilot_passes=1;','peer_passes=pilot_passes=retiring;').replace('p81_deferred=p81_cleanup=0;','p81_deferred=p81_cleanup=p81_announced=0;').replace('marker(fd,RESUME_GATE,RESUME_VALUE)','marker(fd,resume,RESUME_VALUE)').replace('"vt81_recover"','"vt82_recover"')
(p.parent/'release-service/active82-recovery.h').write_text(t)
x=g/'local-launcher.h';t=x.read_text();a=t.index(' if(tx_ok){\n  (void)fresh_peer_round(fd,1);');b=t.index(' if(tx_ok)tx_ok=wait_io',a)
t=t[:a]+''' if(tx_ok){
  tx_ok=0;
  for(unsigned session=1;session<=W82_TEST_SESSIONS;session++){
   if(!wait_session_io("pilot_worker_ready",session,100))break;
   int pass=fresh_peer_round(fd,session);
   if(session==W82_TEST_SESSIONS){tx_ok=pass&&pilot_pass&&pilot_passes==session;break;}
   if(!p81_deferred||!p81_announced||!active82_recover(fd,&s,original_n,idx,wifi_index)){if(p81_deferred)resume_abort=1;break;}
   resumed_s=s;parked=1;control_retired=1;
  }
 }
'''+t[b:];t=t.replace('tx_ok&&peer_passes==2','tx_ok&&peer_passes==W82_TEST_SESSIONS');x.write_text(t)
# The active fixture requires up to 10 minutes per session, not the prior
# 100-second single-packet diagnostic timeout. Separate Rust feature.
edit('CMakeLists.txt','/../release-dual80.a','/../release-repeat82.a')
print('BG82_GENERATED: repeated wake loop, session-specific authorization')
