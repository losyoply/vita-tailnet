"""Active-suspend candidate from immutable BG80. First session keeps
forwarding real selected-peer packets until a physical suspend. Retire
native state and Rust transports, recover exact routes under fresh wake
authority, then build a second session in the same background process.
One wake only for this bounded acceptance; not the public service."""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg81';g.mkdir(exist_ok=True)
for f in (p/'generated-bg80').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-80.txt','-81.txt'),('VT80-','VT81-'),('0x80,','0x81,'),('vt_attach_bg80.skprx','vt_attach_bg81.skprx'),('vt_event_bg80.suprx','vt_event_bg81.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('pilot70-wire.h','P71_ACK=6,P69_LEN','P71_ACK=6,P81_RETIRED=7,P69_LEN')
edit('attach.c','static unsigned io_enabled;','static unsigned io_enabled,p81_unsafe;')
# Existing allocator path deliberately quarantines ambiguous ownership.
# A suspended worker may not silently claim this memory was reclaimed.
edit('attach.c','static int record(SceUID fd,const char *k,uint32_t v){return','static int record(SceUID fd,const char *k,uint32_t v){if(v&&!strcmp(k,"io_quarantined"))p81_unsafe=1;return')
edit('pilot70-kernel.h','static unsigned p70_session;','static unsigned p70_session,p81_retired;')
edit('pilot70-kernel.h',' if((!p69_open&&m.op!=P69_STATUS)',''' if(m.op==P81_RETIRED){
  if(pid!=p69_pid||!p69_same(&m,&p69_plan)||p70_session!=1||p69_open||p71_plane.active||!p81_retired||p81_unsafe||!np_real_wake(m.epoch,np_kernel_event())){rc=ESTALE;goto unlock;}
  m.len=1;rc=ksceKernelMemcpyKernelToUser(u,&m,sizeof m)?EFAULT:0;goto unlock;}
 if((!p69_open&&m.op!=P69_STATUS)''')
edit('pilot70-kernel.h','(p69_state!=5||p71_plane.active||!np_real_wake(p71_plane.ticket.network.native,np_epoch))','(p69_state!=4||!p81_retired||p81_unsafe||p71_plane.active||!np_real_wake(p71_plane.ticket.network.native,np_epoch))')
edit('pilot70-kernel.h','p70_session=session;p69_state=','p70_session=session;p81_retired=0;p69_state=')
edit('pilot70-kernel.h','if(!closed)ok=0;','if(!closed)ok=0;else if(session==1&&!p81_unsafe&&!np_kernel_io()){if(p69_enter()){p81_retired=!p69_open&&!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in;p69_leave();}}')
edit('native-local.h','if(success)success=pilot69_worker(&q,rx,ev,deq,1);','''if(success){
  /* First worker must actually be revoked by a physical suspend, not
   * by the fixture's old STOP or completion criterion. */
  (void)pilot69_worker(&q,rx,ev,deq,1);success=0;uint32_t prior=np_epoch,wake=0;
  if(!p81_retired||p81_unsafe||!record(fd,"active_native_retired",1))goto done;
  for(unsigned i=0;i<6000;i++){if(marker_present(STOP_GATE,STOP_VALUE))goto done;uint32_t e=np_kernel_event();if(np_real_wake(prior,e)){wake=e;break;}ksceKernelDelayThread(100000);}
  if(!wake||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||desc[D_RX]!=rx||desc[D_DEQ]!=deq)goto done;
  if(!record(fd,"active_wake",wake)||!record(fd,"retained_descriptor",1))goto done;
  int armed=0;for(unsigned i=0;i<6000&&np_kernel_event()==wake;i++){if(marker_present(STOP_GATE,STOP_VALUE))goto done;if(marker_present(REARM_GATE,REARM_VALUE)){armed=1;break;}ksceKernelDelayThread(100000);}
  if(!armed||np_kernel_event()!=wake||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||p81_unsafe)goto done;
  stop_baseline=__atomic_load_n(&events[1],__ATOMIC_ACQUIRE);np_kernel_set_epoch(wake);
  if(!owned(cont,a,f,mac))goto done;
  int link=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);
  if(!record(fd,"wake_link_rc",link)||link||!record(fd,"wake_link_ready",1)||!wait_marker(RESUME_GATE,RESUME_VALUE)||!np_kernel_io())goto done;
  success=pilot69_worker(&q,rx,ev,deq,2);
 }''')
# Retain old immutable owner token for recovery. Different wake authority
# only applies after Rust has returned and kernel independently retired.
edit('pilot70-user.h','static int pilot_epoch(void){return','''static int p81_cleanup,p81_wake=-1,p81_shell=-1,p81_deferred,p81_announced;
static int pilot_epoch(void){if(p81_cleanup)return nap.event&&nap.event()==p81_wake&&vtWakeGate()==p81_shell&&vtBackgroundShouldStop()!=1;return''')
edit('pilot70-user.h',' const NPPlan *q=&multi_plan.plan.network;pilot_attempted=1;',' const NPPlan *q=&multi_plan.plan.network;direct_switched=0;pilot_attempted=1;')
edit('pilot70-user.h','if(f->received==M78_TEST_ROUNDS){done+=now>=f->due;continue;}','if(supervisor.session>1&&f->received==M78_TEST_ROUNDS){done+=now>=f->due;continue;}')
edit('pilot70-user.h',' }return done==multi_plan.plan.network.count?1:0;',''' }if(supervisor.session==1){unsigned ready=1;for(unsigned i=0;i<multi_plan.plan.network.count;i++)if(multi_fixture[i].received<M78_TEST_ROUNDS)ready=0;if(ready&&!p81_announced){p81_announced=1;record(pilot_log,"active_sleep_ready",1);}return 0;}return done==multi_plan.plan.network.count?1:0;''')
edit('pilot70-user.h','int vt_fp_multi_finish(int expected){if(!pilot_attempted)return -1;','''int vt_fp_multi_finish(int expected){if(!pilot_attempted)return -1;
 if(supervisor.session==1&&pilot_armed&&nap.event&&nap.event()!=0){p81_deferred=1;record(pilot_log,"active_cleanup_deferred",1);return -1;}''')
x=g/'pilot70-user.h';x.write_text(x.read_text()+'\n#include "../../release-service/active81-recovery.h"\n')
edit('local-launcher.h','if(tx_ok)tx_ok=fresh_peer_round(fd,1)&&pilot_pass&&pilot_passes==1;','''if(tx_ok){
  (void)fresh_peer_round(fd,1);tx_ok=0;
  if(p81_deferred&&p81_announced&&active81_recover(fd,&s,original_n,idx,wifi_index)){
   resumed_s=s;parked=1;control_retired=1;
   if(wait_io("\\npilot_worker_ready=0x00000002\\n",100,0))tx_ok=fresh_peer_round(fd,2)&&pilot_pass&&pilot_passes==2;
  }else if(p81_deferred)resume_abort=1;
 }''')
edit('local-launcher.h','record(fd,"fresh_peer_all_pass",tx_ok&&peer_passes==1);','record(fd,"fresh_peer_all_pass",tx_ok&&peer_passes==2);')
edit('CMakeLists.txt','../forward-route.c ../../4b413/generated/vita_host_route.c','../forward-route.c ../../release-service/recover-route.c ../../4b413/generated/vita_host_route.c')
print('BG81_GENERATED: active-session revoke and one real wake recovery')
