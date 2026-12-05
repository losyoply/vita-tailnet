"""Isolated native integration. Do not modify the accepted source or artifacts.
This stage records exit + route intent, fences and retires forwarding;
it deliberately does not grant a new owner or claim recovery is complete.
"""
from pathlib import Path
import shutil
root=Path(__file__).resolve().parents[1]/'native-sleep-isolated'
src=root/'generated-bg91-layout-v2';dst=root/'generated-bg91-simple-owner'
dst.mkdir(exist_ok=True)
for f in src.iterdir():
 if f.is_file():shutil.copyfile(f,dst/f.name)
def edit(name,a,b):
 p=dst/name;s=p.read_text();assert s.count(a)==1,(name,a[:80],s.count(a));p.write_text(s.replace(a,b))
edit('CMakeLists.txt','SceKernelSuspendForDriver_stub gcc)','SceKernelSuspendForDriver_stub SceProcEventForDriver_stub SceNetPsForDriver_stub gcc)')
edit('CMakeLists.txt','add_executable(vt_attach_kernel attach.c ','add_executable(vt_attach_kernel attach.c ../../service-lifecycle/route-record.c ')
edit('CMakeLists.txt','target_compile_options(vt_attach_kernel PRIVATE','target_include_directories(vt_attach_kernel PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../4b413 ${CMAKE_CURRENT_SOURCE_DIR}/../../4b38d)\ntarget_compile_options(vt_attach_kernel PRIVATE')
edit('pilot70-wire.h','P90_WAKE_STATE=10,','P90_WAKE_STATE=10,P96_ROUTE_BEGIN=11,P96_ROUTE_COMMIT=12,P96_ROUTE_CLEAR=13,P97_RECOVER_ROUTES=14,P97_RECOVERY_INFO=15,P97_VERIFY_PARKED=16,P97_CLAIM_RETAINED=17,P97_QUERY_RETAINED=18,P97_MARK_PARKED=19,')
edit('attach.yml','        - vtPilot69','        - vtPilot69\n    VitaNativeOwnerKernel:\n      syscall: false\n      functions:\n        - vtNativeReleaseOwner')
edit('pilot70-kernel.h','static uint8_t p71_scratch[TF_MTU];','''static uint8_t p71_scratch[TF_MTU];
#include "../../service-lifecycle/native-owner-event.h"
#include "../../service-lifecycle/route-record.h"
static VtRouteRecord sl_routes;
#include "../../service-lifecycle/native-route-read.h"
static int sl_live_guard(void *v,const VtRouteIntent *i){
 SlReadContext *c=v;
 return c&&i&&c->pid==(SceUID)i->pid&&i->pid==p90_owner&&i->session==p70_session&&i->shell==(unsigned)p90_shell&&sl_owner_bound&&!sl_dead()&&np_kernel_io()&&np_epoch==c->epoch&&!p81_unsafe;
}
''')
edit('attach.c','if(np_register()<0)return -1;','''if(np_register()<0)return -1;
 /* A power callback is already registered: never unload its code on a
  * second registration failure. No worker or interface is created. */
 if(sl_register()<0)return SCE_KERNEL_START_SUCCESS;''')
edit('pilot70-kernel.h',' if(m.op==P90_WAKE_STATE){',''' if(sl_dead()){rc=ESTALE;goto unlock;}
 if(m.op==P96_ROUTE_BEGIN){
  if(sl_routes.phase!=VRR_PARKED||!vrr_matches(&sl_routes,pid,m.session,m.epoch,m.shell)||sl_routes.intent.wifi!=(m.peer>>16)||sl_routes.intent.virt!=(m.peer&65535u)||!p69_open||p69_state||!np_kernel_io()||pid!=(SceUID)p90_owner||m.epoch!=np_epoch||m.session!=p70_session||m.shell!=(unsigned)p90_shell||!m.len||m.len>sizeof m.ip||!m78_decode(&m78_plan,m.ip,m.len)||m.own!=m78_plan.plan.network.own||memcmp(m.nonce,m78_plan.plan.network.nonce,16)){rc=ESTALE;goto unlock;}
  VtRouteIntent i={.pid=(uint32_t)pid,.session=m.session,.native=m.epoch,.shell=m.shell,.own=m.own,.wifi=m.peer>>16,.virt=m.peer&65535u,.count=m78_plan.plan.network.count,.control=m78_plan.plan.network.control,.relays=m78_plan.plan.relays};
  for(unsigned n=0;n<i.count;n++)i.peers[n]=m78_plan.plan.network.peers[n].ip;
  SlReadContext c={.scratch=u,.pid=pid,.epoch=np_epoch};VtRouteOps o={.ctx=&c,.guard=sl_live_guard,.read=sl_route_read};
  if(!sl_park_network(&c,i.wifi,i.virt)){rc=ESTALE;goto unlock;}
  memset(&sl_routes,0,sizeof sl_routes);
  if(vrr_capture(&sl_routes,&i,&o))rc=0;
  else{(void)vrr_parked_record(&sl_routes,pid,m.session,m.epoch,m.shell,i.wifi,i.virt);rc=ESTALE;}
  goto unlock;
 }
 if(m.op==P96_ROUTE_COMMIT||m.op==P96_ROUTE_CLEAR){
  if(pid!=(SceUID)p90_owner||!vrr_matches(&sl_routes,pid,m.session,m.epoch,m.shell)){rc=ESTALE;goto unlock;}
  SlReadContext c={.scratch=u,.pid=pid,.epoch=np_epoch};VtRouteOps o={.ctx=&c,.guard=sl_live_guard,.read=sl_route_read};
  if(m.op==P96_ROUTE_COMMIT){if(!p69_open||p69_state||!np_kernel_io()||m.epoch!=np_epoch||m.session!=p70_session||m.len){rc=ESTALE;goto unlock;}rc=vrr_observe_installed(&sl_routes,&o)?0:ESTALE;goto unlock;}
  int quiet=!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in&&!p81_unsafe;
  int same=p69_state==5&&p69_open&&np_kernel_io()&&m.epoch==np_epoch;
  int wake=p81_retired&&!p69_open&&__atomic_load_n(&p90_wake_stage,__ATOMIC_ACQUIRE)==2&&m.epoch==p90_previous&&m.session==p70_session&&np_real_wake(m.epoch,np_kernel_event());
  unsigned wifi=sl_routes.intent.wifi,virt=sl_routes.intent.virt;
  rc=ESTALE;
  if(quiet&&(same||wake)&&sl_park_network(&c,wifi,virt)&&vrr_clear_live(&sl_routes,&o))
   rc=vrr_parked_record(&sl_routes,pid,m.session,m.epoch,m.shell,wifi,virt)?0:EIO;
  goto unlock;
 }
 if(m.op==P90_WAKE_STATE){''')
edit('pilot70-kernel.h','static RSTicket p71_ticket(void)', '#include "../../service-lifecycle/native-recovery.h"\nstatic RSTicket p71_ticket(void)')
edit('pilot70-kernel.h','||memcmp(title,"VTBG00004",10))goto done;',')goto done;\n int manager=!memcmp(title,"VTBG00003",10);if(!manager&&memcmp(title,"VTBG00004",10))goto done;')
edit('pilot70-kernel.h',' if(sl_dead()){rc=ESTALE;goto unlock;}',''' if(manager){rc=m.op>=P97_RECOVER_ROUTES&&m.op<=P97_VERIFY_PARKED?sl_recover_routes(u,pid,&m):EACCES;goto unlock;}
 if(m.op==P97_CLAIM_RETAINED||m.op==P97_QUERY_RETAINED){rc=sl_claim_retained(u,pid,&m);goto unlock;}
 if(sl_dead()){rc=ESTALE;goto unlock;}
 if(m.op==P97_MARK_PARKED){
  rc=ESTALE;unsigned wifi=m.peer>>16,virt=m.peer&65535u;
  if(m.len||m.own||!p69_open||p69_state||!np_kernel_io()||pid!=(SceUID)p90_owner||m.epoch!=np_epoch||m.session!=p70_session||m.shell!=(unsigned)p90_shell||p81_unsafe||p71_plane.active||p71_plane.channel.active||p71_plane.edge.active||p69_out||p69_in||!sl_owner_bound)goto unlock;
  if(sl_routes.phase!=VRR_EMPTY&&(sl_routes.phase!=VRR_PARKED||sl_routes.intent.pid!=(unsigned)pid||sl_routes.intent.wifi!=wifi||sl_routes.intent.virt!=virt))goto unlock;
  if(sl_routes.phase==VRR_PARKED&&vrr_matches(&sl_routes,pid,m.session,m.epoch,m.shell)){rc=0;goto unlock;}
  SlReadContext c={.scratch=u,.pid=pid,.epoch=np_epoch};
  if(sl_park_network(&c,wifi,virt)&&!sl_dead())rc=vrr_parked_record(&sl_routes,pid,m.session,m.epoch,m.shell,wifi,virt)?0:ESTALE;
  goto unlock;
 }''')
edit('pilot70-kernel.h',' p70_session=session;p90_bind_shell=', ' sl_capture_driver(q,rx,ev,deq);\n p70_session=session;p90_bind_shell=')
edit('pilot70-kernel.h','  p90_owner=(uint32_t)pid;p90_shell=', '  if(!sl_bind((unsigned)pid)){rc=ESTALE;goto unlock;}p90_owner=(uint32_t)pid;p90_shell=')
edit('pilot70-kernel.h','  p70_session=p86_lease.serial;p69_state=0;','  p70_session=p86_lease.serial;if(sl_routes.phase==VRR_PARKED)sl_routes.intent.session=p70_session;p69_state=0;')
edit('pilot70-kernel.h','if(m.op==P69_START){if(p69_state','if(m.op==P69_START){if(sl_routes.phase!=VRR_INSTALLED||!vrr_matches(&sl_routes,pid,m.session,m.epoch,m.shell)||p69_state')
edit('pilot70-kernel.h','if(!m78_decode(&m78_plan,m.ip,m.len)||m.own!=m78_plan.plan.network.own||memcmp(m.nonce,m78_plan.plan.network.nonce,16)){rc=EINVAL;goto unlock;}p69_pid=pid;', '''if(!m78_decode(&m78_plan,m.ip,m.len)||m.own!=m78_plan.plan.network.own||memcmp(m.nonce,m78_plan.plan.network.nonce,16)){rc=EINVAL;goto unlock;}
  if(sl_routes.intent.own!=m.own||sl_routes.intent.count!=m78_plan.plan.network.count){rc=EINVAL;goto unlock;}
  for(unsigned n=0;n<sl_routes.intent.count;n++)if(sl_routes.intent.peers[n]!=m78_plan.plan.network.peers[n].ip){rc=EINVAL;goto unlock;}
  p69_pid=pid;''')
edit('pilot70-kernel.h','   if(!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())){p69_leave();break;}','''   if(sl_dead()||!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())){
    if(p69_state==2){p69_state=3;record(q->fd,"owner_exit_retire",p70_session);}
    else if((p69_state==0||p69_state==1||p69_state==5)&&!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in&&!p81_unsafe){
     /* Before any data session exists, preserve state zero so a late
      * initial heartbeat can bind. An abandoned started session parks. */
     if(p69_state||sl_dead()){p69_state=5;p86_lease.retired=1;}
     p69_leave();ksceKernelDelayThread(100000);continue;
    }else if(p69_state!=3){p69_leave();break;}
   }''')
edit('pilot70-kernel.h','if(m.op==P69_START){if(sl_routes.phase','if(m.op==P69_START){if(!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())||sl_routes.phase')
edit('pilot70-kernel.h',' if(p69_state!=2){p77_phase_busy++;',' if(p69_state!=2||!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())){p77_phase_busy++;')
edit('pilot70-user.h','#include "../forward-route.h"','#include "../forward-route.h"\n#include "../../service-lifecycle/route-record.h"')
edit('pilot70-user.h','int vt_fp_multi_start(const uint8_t *wire,unsigned len){','''static int sl_report_route(unsigned op){
 static P69Message m;memset(&m,0,sizeof m);m.op=op;m.epoch=pilot_token.native;m.shell=(uint32_t)pilot_token.shell;m.session=(uint32_t)pilot_token.serial;
 if(op==P96_ROUTE_BEGIN){m=pilot_msg;m.op=op;m.peer=(pilot_wifi<<16)|pilot_idx;}
 for(unsigned n=0;n<20;n++){int rc=pilot_call(&m,sizeof m);if(!rc)return 1;if(rc!=EAGAIN)return 0;sceKernelDelayThread(3000);}return 0;
}
static int sl_mark_parked(void){
 P69Message m={.op=P97_MARK_PARKED,.epoch=supervisor.native_epoch,.session=supervisor.session,.shell=(unsigned)supervisor.shell_epoch,.peer=(pilot_wifi<<16)|pilot_idx};
 for(unsigned i=0;i<20;i++){int rc=pilot_call(&m,sizeof m);if(rc!=EAGAIN)return rc==0;sceKernelDelayThread(3000);}return 0;
}
int vt_fp_multi_start(const uint8_t *wire,unsigned len){''')
edit('pilot70-user.h',' if(!pilot_alias(LOCAL_IP,TEST_MASK))return -1;',' if(!pilot_alias(LOCAL_IP,TEST_MASK)||!sl_report_route(P96_ROUTE_BEGIN))return -1;')
edit('pilot70-user.h',' rc=m78_wait(P69_START,0);',' if(!sl_report_route(P96_ROUTE_COMMIT))return -1;\n rc=m78_wait(P69_START,0);')
edit('managed91-wake.h',' if(!ok)return 0;\n p90_retire_pending=0;',' if(!ok||!sl_report_route(P96_ROUTE_CLEAR))return 0;\n p90_retire_pending=0;')
edit('managed91-wake.h','  pilot_changed=0;pilot_attempted=0;mutating=0;','  if(!sl_report_route(P96_ROUTE_CLEAR))goto fail;\n  pilot_changed=0;pilot_attempted=0;mutating=0;')
# A failed HTTPS/DNS attempt can return before its resolver thread has
# actually disappeared. Do not kill the resident owner on that first
# observation; never start new transport while the old registry is live.
edit('fresh_peer78.h','static unsigned peer_transport_retired;', 'static unsigned peer_transport_retired,peer_round_checked,peer_stage;')
edit('fresh_peer78.h',' if(peer_match(p,n,"REGISTER_AUTHORIZED"))peer_auth++;', ''' if(peer_match(p,n,"EXISTING_IDENTITY_READY"))peer_stage=2;
 else if(peer_match(p,n,"CONTROL_KEY_OK"))peer_stage=3;
 else if(peer_match(p,n,"CONTROL_UPGRADE_OK"))peer_stage=4;
 else if(peer_match(p,n,"CONTROL_NOISE_OK"))peer_stage=5;
 else if(peer_match(p,n,"CONTROL_EARLY_OK"))peer_stage=6;
 else if(peer_match(p,n,"HTTP2_OPEN"))peer_stage=7;
 else if(peer_match(p,n,"REGISTER_AUTHORIZED")){peer_stage=8;peer_auth++;}
 else if(peer_match(p,n,"NETMAP_REQUEST"))peer_stage=9;
 else if(n>=14&&!memcmp(p,"BG_ID_OPEN_RC=",14))peer_stage=10;''')
edit('fresh_peer78.h',' peer_transport_retired=0;',' peer_transport_retired=peer_round_checked=peer_stage=0;')
edit('fresh_peer78.h',' if(peer_gate<0||!vt_io_generation(peer_gate))return 0;', ''' if(peer_gate<0)return 0;
 peer_round_checked=1;
 if(!vt_io_generation(peer_gate)){record(fd,"fresh_peer_admission_pending",session);return 0;}''')
edit('fresh_peer78.h',' record(fd,"fresh_peer_begin",session);',' peer_stage=1;record(fd,"fresh_peer_begin",session);')
edit('fresh_peer78.h',' record(fd,"fresh_peer_rc",rc);',' record(fd,"fresh_peer_stage",peer_stage);record(fd,"fresh_peer_live_after",live);record(fd,"fresh_peer_rc",rc);')
# Extract the original managed service loop verbatim, not the synthetic
# cold-start fixture. Both initial attachment and retained rebind use it.
p=dst/'local-launcher.h';s=p.read_text();a=s.index('  m90_main_tid=sceKernelGetThreadId();');b=s.index('\n  if(m83_initialized){m83_proof=0;',a)
loop=s[a:b].replace('m90_wake(fd,&s,original_n,idx,wifi_index)){resumed_s=s;parked=1;continue;}','m90_wake(fd,s,original_n,idx,wifi_index))continue;')
loop=loop.replace('   (void)fresh_peer_round(fd,supervisor.session);','   if(!pilot_changed&&!pilot_attempted&&!pilot_armed&&!sl_mark_parked()){record(fd,"park_record_failed",supervisor.session);break;}\n   (void)fresh_peer_round(fd,supervisor.session);')
loop=loop.replace('   (void)fresh_peer_round(fd,supervisor.session);','   (void)fresh_peer_round(fd,supervisor.session);\n   sl_wait_transport(fd);')
assert 'resumed_s' not in loop and 'parked=' not in loop
s=s[:a]+'  sl_managed_loop(fd,&s,original_n,idx,wifi_index);'+s[b:]
s=s.replace('static void local_test(', '#include "../../service-lifecycle/reconnect-drain.h"\nstatic void sl_managed_loop(SceUID fd,int *s,int original_n,unsigned idx,unsigned wifi_index){\n'+loop+'\n}\nstatic void local_test(',1);p.write_text(s)
edit('launcher.c','#define VT_LOGIN_COLD_PREPARE 1','#include "../../service-lifecycle/child-rebind.h"\n#define VT_SIMPLE_RETAINED 1\n#define VT_LOGIN_COLD_PREPARE 1')
edit('launcher.c','if(promoted)rc=fixture();','if(promoted)rc=sl_reuse_ready?sl_reuse_run():fixture();')
edit('launcher.c','int gate=vtWakeGate(),ticket=-1,rc=1;','int gate=vtWakeGate(),ticket=-1,rc=1,entered=0;')
edit('launcher.c','if(promoted)rc=sl_reuse_ready?sl_reuse_run():fixture();','if(promoted){if(sl_reuse_ready){rc=sl_reuse_run();entered=sl_reuse_claimed;}else{entered=1;rc=fixture();}}')
edit('launcher.c','if(ticket>0)(void)vtBackgroundHandoff(4,(unsigned)ticket);','if(ticket>0&&!entered)(void)vtBackgroundHandoff(4,(unsigned)ticket);')
print('BG91_SIMPLE_OWNER_GENERATED')
