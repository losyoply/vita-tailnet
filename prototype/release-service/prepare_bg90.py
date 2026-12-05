"""Integrated candidate: BG89 same-epoch cleanup + BG82 active/idle wake.
Keep the proven Rust transport archive and earlier builds unchanged.
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg90';g.mkdir(exist_ok=True)
for f in (p/'generated-bg89').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-89.txt','-90.txt'),('VT89-','VT90-'),('0x89,','0x90,'),('vt_attach_bg89.skprx','vt_attach_bg90.skprx'),('vt_event_bg89.suprx','vt_event_bg90.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('pilot70-wire.h','P86_REARM=9,','P86_REARM=9,P90_WAKE_STATE=10,')
edit('pilot70-kernel.h','static M86Lease p86_lease;','''static M86Lease p86_lease;
#include "../../release-service/managed90-lifecycle.h"
static uint32_t p90_previous,p90_target,p90_owner;
static unsigned p90_wake_stage;
static int p90_shell,p90_bind_shell;
''')
edit('pilot70-kernel.h',' if(m.op==P86_HEARTBEAT){',''' if(m.op==P90_WAKE_STATE){
  unsigned stage=__atomic_load_n(&p90_wake_stage,__ATOMIC_ACQUIRE);
  if(!stage||!p81_retired||p81_unsafe||p69_open||p71_plane.active||p71_plane.channel.active||p71_plane.edge.active||p69_out||p69_in||pid!=(SceUID)p90_owner||m.session!=p70_session||m.epoch!=p90_previous||m.shell!=(unsigned)p90_shell||np_kernel_event()!=p90_target||!np_real_wake(m.epoch,p90_target)){rc=ESTALE;goto unlock;}
  m.len=stage;rc=ksceKernelMemcpyKernelToUser(u,&m,sizeof m)?EFAULT:0;goto unlock;}
 if(m.op==P86_HEARTBEAT){''')
edit('pilot70-kernel.h','if(!p69_open||!np_kernel_io()||m.epoch!=np_epoch||m.shell!=0||m.session!=p70_session||p81_unsafe||!m86_touch(&p86_lease,(uint32_t)pid,m.session,ksceKernelGetSystemTimeWide())){rc=ESTALE;goto unlock;}rc=0;goto unlock;}','''if(!p69_open||!np_kernel_io()||m.epoch!=np_epoch||m.session!=p70_session||p81_unsafe||(p90_owner&&p90_owner!=(uint32_t)pid)||(p90_bind_shell?!m90_shell_bind(p90_shell,(int)m.shell):m.shell!=(unsigned)p90_shell)||!m86_touch(&p86_lease,(uint32_t)pid,m.session,ksceKernelGetSystemTimeWide())){rc=ESTALE;goto unlock;}
  p90_owner=(uint32_t)pid;p90_shell=(int)m.shell;p90_bind_shell=0;rc=0;goto unlock;}''')
edit('pilot70-kernel.h','m.epoch==np_epoch&&m.shell==0&&pid==p69_pid','m.epoch==np_epoch&&m.shell==(unsigned)p90_shell&&!p90_bind_shell&&pid==p69_pid')
edit('pilot70-kernel.h','(!m.epoch?(m.shell!=0||m.session!=p86_lease.serial||p86_lease.pid!=(uint32_t)pid):(m.shell>0x7fffffffu||(m.shell&3u)!=2u||m.shell<=(unsigned)p71_plane.ticket.network.shell||!np_real_wake(p71_plane.ticket.network.native,m.epoch)||m.session!=p71_plane.ticket.serial+1))','(p90_bind_shell||m.shell!=(unsigned)p90_shell||m.session!=p86_lease.serial||p86_lease.pid!=(uint32_t)pid||p90_owner!=(uint32_t)pid)')
edit('pilot70-kernel.h','session!=p70_session+1||(session==1?(p69_state!=0||np_epoch!=0):(p69_state!=4||!p81_retired||p81_unsafe||p71_plane.active||!np_real_wake(p71_plane.ticket.network.native,np_epoch)))','(session==1?(p70_session||p69_state!=0||np_epoch!=0):(!m90_next_serial(p70_session,session)||!p81_retired||p81_unsafe||p71_plane.active||p71_plane.channel.active||p71_plane.edge.active||!np_real_wake(p90_previous,np_epoch)))')
edit('pilot70-kernel.h','p70_session=session;p86_lease=(M86Lease){.serial=session,.last=ksceKernelGetSystemTimeWide()};','p70_session=session;p90_bind_shell=session!=1;__atomic_store_n(&p90_wake_stage,0,__ATOMIC_RELEASE);p86_lease=(M86Lease){.serial=session,.pid=p90_owner,.last=ksceKernelGetSystemTimeWide()};')
edit('pilot70-kernel.h','session<W82_TEST_SESSIONS&&!p81_unsafe&&!np_kernel_io()','!p81_unsafe&&!np_kernel_io()&&p90_owner')
# Kernel remains parked across a real power generation; neither user code
# nor diagnostic text can grant a new packet worker before native proof.
edit('native-local.h','if(success)success=pilot69_worker(&q,rx,ev,deq,1);','''if(success){
  unsigned session=1;
  for(;;){
   success=pilot69_worker(&q,rx,ev,deq,session);
   uint32_t prior=np_epoch,wake=0;char rearm[96],resume[96];
   unsigned retiring=p70_session;
   if(!p81_retired||p81_unsafe||!retiring||retiring==UINT32_MAX||!record(fd,"active_native_retired",retiring))break;
   while(!marker_present(STOP_GATE,STOP_VALUE)){uint32_t e=np_kernel_event();if(np_real_wake(prior,e)){wake=e;break;}ksceKernelDelayThread(100000);}
   if(!wake||!w82_gate(rearm,REARM_GATE,wake)||!w82_gate(resume,RESUME_GATE,wake)||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||desc[D_RX]!=rx||desc[D_DEQ]!=deq)break;
   p90_previous=prior;p90_target=wake;__atomic_store_n(&p90_wake_stage,1,__ATOMIC_RELEASE);
   record(fd,"active_wake",wake);record(fd,"retained_descriptor",retiring);
   while(np_kernel_event()==wake&&!marker_present(STOP_GATE,STOP_VALUE)&&!marker_present(rearm,REARM_VALUE))ksceKernelDelayThread(100000);
   if(np_kernel_event()!=wake||!marker_present(rearm,REARM_VALUE)||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||p81_unsafe)break;
   stop_baseline=__atomic_load_n(&events[1],__ATOMIC_ACQUIRE);np_kernel_set_epoch(wake);
   if(!owned(cont,a,f,mac))break;
   int link=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);
   if(!record(fd,"wake_link_rc",link)||link)break;
   __atomic_store_n(&p90_wake_stage,2,__ATOMIC_RELEASE);record(fd,"wake_link_ready",retiring);
   while(np_kernel_event()==wake&&!marker_present(STOP_GATE,STOP_VALUE)&&!marker_present(resume,RESUME_VALUE))ksceKernelDelayThread(100000);
   if(!marker_present(resume,RESUME_VALUE)||!np_kernel_io())break;
   session=retiring+1;
  }
 }''')
# Do not attempt route mutation while Rust still owns network sockets.
# Hand off to the outer supervisor after positive worker retirement.
x=g/'pilot70-user.h';t=x.read_text();a=t.index('static int m89_wait_retire(void);');b=t.index('\n#define VT_MANAGED86',a)
t=t[:a]+'''static unsigned p90_retire_pending;
static void m90_pending(void);
int vt_fp_multi_finish(int expected){
 (void)expected;if(!pilot_attempted)return -1;
 if(!pilot_epoch())return -1; /* sleep: outer supervisor obtains proof */
 m90_pending();
 if(!pilot_armed){resume_abort=1;return -1;} /* partial setup not proved */
 (void)m78_wait(P69_STOP,0);
 for(unsigned i=0;i<100&&pilot_epoch();i++){
  if(!m78_cmd(P69_STATUS,0)&&pilot_msg.len==5){pilot_armed=0;p90_retire_pending=1;record(pilot_log,"retire_terminal_state",5);return -1;}
  sceKernelDelayThread(100000);
 }
 if(pilot_epoch())resume_abort=1;
 return -1;
}
'''+t[b:];x.write_text(t)
# Suppress repeated diagnostic writes from read-only owner samples.
edit('pilot70-user.h','int a=fetch(pilot_log,&post,"pilot_list","pilot_canary"),b=fetch(pilot_log,&repeat,"pilot_repeat","pilot_repeat_canary");','prepare(&post);int a=sceNetSyscallGetIfList(post.data,COUNT);prepare(&repeat);int b=sceNetSyscallGetIfList(repeat.data,COUNT);if(!valid(&post,a)||!valid(&repeat,b))return 0;')
edit('pilot70-user.h','static int m86_rearm(void){','''#include "../../release-service/managed90-lifecycle.h"
#include "../../release-service/managed90-wake.h"
static SceUID m90_main_tid;
void vt90_checkpoint(void){
 if(sceKernelGetThreadId()!=m90_main_tid||!peer_active||!m90_same_epoch())return;
 (void)m83_service_beat();m83_update(0);
}
static int m86_rearm(void){''')
edit('io_wrap.c','static int permit(int cleanup){','''extern void vt90_checkpoint(void);
static int permit(int cleanup){
 vt90_checkpoint();''')
edit('local-launcher.h','''  while(nap.event&&nap.event()==(int)supervisor.native_epoch&&vtWakeGate()==supervisor.shell_epoch&&vtBackgroundShouldStop()!=1){
   if(!m86_heartbeat())break;
   (void)fresh_peer_round(fd,supervisor.session);''','''  m90_main_tid=sceKernelGetThreadId();
  while(vtBackgroundShouldStop()!=1){
   if(!nap.event||nap.event()!=(int)supervisor.native_epoch||vtWakeGate()!=supervisor.shell_epoch){
    if(m90_wake(fd,&s,original_n,idx,wifi_index)){resumed_s=s;parked=1;continue;}
    break;
   }
   if(!m86_heartbeat())break;
   if(!m90_underlay_wait(fd,idx,wifi_index)){if(!resume_abort)continue;break;}
   (void)fresh_peer_round(fd,supervisor.session);
   if(!nap.event||nap.event()!=(int)supervisor.native_epoch||vtWakeGate()!=supervisor.shell_epoch)continue;
   if(p90_retire_pending&&peer_transport_retired&&!m90_retire_same()){
    if(!nap.event||nap.event()!=(int)supervisor.native_epoch||vtWakeGate()!=supervisor.shell_epoch)continue;
    resume_abort=1;
   }''')
edit('local-launcher.h','''   if(m83_initialized){m83_proof=0;m83_ip=0;m83.phase=UI_ERROR;m83_update(1);}record(fd,"managed_terminal_intent",m83.wanted);break;
  }
  tx_ok=0;''','''   break;
  }
  if(m83_initialized){m83_proof=0;m83_ip=0;m83.phase=UI_ERROR;m83_update(1);}
  record(fd,"managed_terminal_intent",m83.wanted);resume_abort=1;tx_ok=0;''')
print('BG90_GENERATED: same-epoch deferred retirement and generation-bound active/idle wake')
