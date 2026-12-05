"""BG70: preserve the hardware-proven BG68 two-park recovery and BG69
actual system UDP pilot. Three independently retired forwarding sessions.
No deployment, no modification of BG68/BG69 source or binaries.
"""
from pathlib import Path
p=Path(__file__).resolve().parent;s=p/'generated-bg68';g=p/'generated-bg70';g.mkdir(exist_ok=True)
for f in s.iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-68.txt','-70.txt'),('VT68-','VT70-'),('0x68,','0x70,'),('vt_attach_bg68.skprx','vt_attach_bg70.skprx'),('vt_event_bg68.suprx','vt_event_bg70.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,old,new):
    x=g/f;t=x.read_text();assert t.count(old)==1,(f,old,t.count(old));x.write_text(t.replace(old,new))
for name in ('wire','kernel','user'):
    t=(p/f'pilot69-{name}.h').read_text().replace('"pilot69-wire.h"','"pilot70-wire.h"')
    (g/f'pilot70-{name}.h').write_text(t)
edit('pilot70-wire.h','uint32_t op,epoch,own,peer,len;','uint32_t op,epoch,own,peer,len,shell,session;')
edit('pilot70-wire.h','sizeof(P69Message)==96','sizeof(P69Message)==104')
edit('pilot70-wire.h','a->epoch==b->epoch&&a->own','a->epoch==b->epoch&&a->shell==b->shell&&a->session==b->session&&a->own')
edit('pilot70-kernel.h','#include "forward-session.h"','#include "../forward-session.h"')
edit('pilot70-kernel.h','static SceUID p69_pid;','static SceUID p69_pid;\nstatic unsigned p70_session;')
edit('pilot70-kernel.h','if(p69_state||!p69_start_valid(&m))','if(p69_state||!p69_start_valid(&m)||m.session!=p70_session||(p69_pid&&p69_pid!=pid)||(!m.epoch?(m.shell!=0||m.session!=1):(m.shell>0x7fffffffu||(m.shell&3u)!=2u||m.shell<=(unsigned)p69_forward.token.shell||!np_real_wake(p69_forward.token.native,m.epoch)||m.session!=p69_forward.token.serial+1)))')
edit('pilot70-kernel.h','p69_plan.epoch==t.native&&owned','p69_plan.epoch==t.native&&p69_plan.shell==(uint32_t)t.shell&&p69_plan.session==t.serial&&owned')
edit('pilot70-kernel.h','uint32_t rx,uint32_t ev,uint32_t deq){\n if(!p69_enter())return 0;\n p69_open=1;p69_leave();\n int ok=0;P69Native p={q,rx,ev,deq};FFToken token={0,0,1};','''uint32_t rx,uint32_t ev,uint32_t deq,unsigned session){
 if(!p69_enter())return 0;
 if(p69_open||!np_kernel_io()||session!=p70_session+1||(session==1?(p69_state!=0||np_epoch!=0):(p69_state!=5||p69_forward.state!=FF_PARKED||!np_real_wake(p69_forward.token.native,np_epoch)))){p69_leave();return 0;}
 p70_session=session;p69_state=p69_out=p69_in=p69_sent=p69_received=0;p69_open=1;memset(&p69_plan,0,sizeof p69_plan);p69_leave();
 if(!record(q->fd,"pilot_worker_ready",session))return 0;
 int ok=0;P69Native p={q,rx,ev,deq};FFToken token={np_epoch,0,session};''')
edit('pilot70-kernel.h','p69_state=2;if(ff_start','token.shell=(int)p69_plan.shell;p69_state=2;if(ff_start')
edit('pilot70-kernel.h','(void)ff_retire(&p69_forward,token);p69_state=ok?5:4;','if(ff_retire(&p69_forward,token))ok=0;p69_state=ok?5:4;')
edit('pilot70-kernel.h','if(p69_enter()){p69_open=0;if(p69_state!=5)p69_state=4;me_stop(&p69_forward.edge);memset(p69_tx,0,sizeof p69_tx);memset(p69_rx,0,sizeof p69_rx);p69_out=p69_in=0;p69_leave();}', '''int closed=0;for(unsigned i=0;i<100;i++){if(p69_enter()){p69_open=0;if(p69_state!=5)p69_state=4;me_stop(&p69_forward.edge);memset(p69_tx,0,sizeof p69_tx);memset(p69_rx,0,sizeof p69_rx);p69_out=p69_in=0;p69_leave();closed=1;break;}ksceKernelDelayThread(1000);}if(!closed)ok=0;''')
edit('pilot70-kernel.h','record(q->fd,"pilot_worker_pass",ok);return ok;','record(q->fd,"pilot_worker_pass",ok?session:0);return ok;')
edit('pilot70-user.h','#include "forward-route.h"\n#include "../4b31a/mask-read.h"','#include "../forward-route.h"\n#include "../../4b31a/mask-read.h"')
edit('pilot70-user.h','static unsigned pilot_idx,pilot_wifi;','static unsigned pilot_idx,pilot_wifi,pilot_passes;\nstatic FFToken pilot_token;')
edit('pilot70-user.h','nap.event()==0&&vtWakeGate()==0','nap.event()==(int)supervisor.native_epoch&&vtWakeGate()==supervisor.shell_epoch&&supervisor.session==pilot_passes+1')
edit('pilot70-user.h','p->token.serial!=1||p->token.native||p->token.shell','p->token.serial!=pilot_token.serial||p->token.native!=pilot_token.native||p->token.shell!=pilot_token.shell')
edit('pilot70-user.h','t.serial==1&&!pilot_armed','t.serial==pilot_token.serial&&t.native==pilot_token.native&&t.shell==pilot_token.shell&&!pilot_armed')
edit('pilot70-user.h','pilot_attempted=1;pilot_msg=(P69Message){.op=P69_START,.own=own,.peer=peer};','''pilot_attempted=1;pilot_token=(FFToken){supervisor.native_epoch,supervisor.shell_epoch,supervisor.session};
 pilot_msg=(P69Message){.op=P69_START,.epoch=pilot_token.native,.shell=(uint32_t)pilot_token.shell,.session=(uint32_t)pilot_token.serial,.own=own,.peer=peer};''')
edit('pilot70-user.h','FRPlan p={.token={0,0,1},','FRPlan p={.token=pilot_token,')
edit('pilot70-user.h','record(pilot_log,"pilot_system_pass",pilot_pass);return pilot_pass?0:-1;','''record(pilot_log,"pilot_system_pass",pilot_pass);if(pilot_pass){pilot_passes++;pilot_attempted=pilot_changed=0;record(pilot_log,"pilot_session_pass",pilot_passes);}return pilot_pass?0:-1;''')
edit('attach.yml','        - vtNativeSleepEvent','        - vtNativeSleepEvent\n        - vtPilot69')
edit('native-local.h','static uint8_t tx_frame_buf[FRAME_MAX],rx_frame_buf[FRAME_MAX];','#include "pilot70-kernel.h"\nstatic uint8_t tx_frame_buf[FRAME_MAX],rx_frame_buf[FRAME_MAX];')
edit('native-local.h','int second=seq==12;\n   if(!record(fd,second?','int second=seq==12;\n   if(!pilot69_worker(&q,rx,ev,deq,seq/6))break;\n   if(!record(fd,second?')
edit('native-local.h','success=completed==ROUND_COUNT;','success=completed==ROUND_COUNT;\n if(success)success=pilot69_worker(&q,rx,ev,deq,3);')
edit('launcher.c','#include "../event_api.h"','#include "../pilot69-api.h"\nint (*pilot_call)(void *,unsigned);')
edit('launcher.c','helper_status||!nap.event||nap.event()!=0)goto done;','helper_status||!nap.event||nap.event()!=0||!nap.pilot)goto done;\n pilot_call=nap.pilot;')
edit('local-launcher.h','#include "../user_recovery_bg66.h"','#include "../user_recovery_bg66.h"\n#include "pilot70-user.h"')
edit('local-launcher.h','''   if(!wait_io(second?"\\nbefore_twelve_parked=0x00000001\\n":"\\nbefore_six_parked=0x00000001\\n",100,0))break;
   if(sceNetSyscallClose(udp)<0){udp=-1;break;}udp=-1;
   parked=1;control_retired=1;
   if(sceNetSyscallClose(s)<0)break;
   s=-1;
   if(!fresh_peer_round(fd,received/6))break;''','''   char ready[64];snprintf(ready,sizeof ready,"\\npilot_worker_ready=0x%08X\\n",seq/6);
   if(!wait_io(ready,100,0))break;
   if(sceNetSyscallClose(udp)<0){udp=-1;break;}udp=-1;
   pilot_log=fd;pilot_fd=s;pilot_n=original_n;pilot_idx=idx;pilot_wifi=wifi_index;pilot_pass=0;
   if(!fresh_peer_round(fd,received/6)||!pilot_pass||pilot_passes!=seq/6)break;
   if(!wait_io(second?"\\nbefore_twelve_parked=0x00000001\\n":"\\nbefore_six_parked=0x00000001\\n",100,0))break;
   parked=1;control_retired=1;
   if(sceNetSyscallClose(s)<0)break;
   s=-1;''')
edit('local-launcher.h',''' tx_ok=wait_io("\\nio_test_pass=0x00000001\\n",100,0);record(fd,"udp_tx_exact",tx_ok);
 if(tx_ok){if(sceNetSyscallClose(udp)<0)tx_ok=0;udp=-1;}
 if(tx_ok)tx_ok=fresh_peer_round(fd,3);
 record(fd,"fresh_peer_all_pass",tx_ok&&peer_passes==3);''',''' tx_ok=wait_io("\\npilot_worker_ready=0x00000003\\n",100,0);record(fd,"udp_tx_exact",tx_ok);
 if(tx_ok){if(sceNetSyscallClose(udp)<0)tx_ok=0;udp=-1;}
 pilot_log=fd;pilot_fd=s;pilot_n=original_n;pilot_idx=idx;pilot_wifi=wifi_index;pilot_pass=0;
 if(tx_ok)tx_ok=fresh_peer_round(fd,3)&&pilot_pass&&pilot_passes==3;
 if(tx_ok)tx_ok=wait_io("\\nio_test_pass=0x00000001\\n",100,0);
 record(fd,"fresh_peer_all_pass",tx_ok&&peer_passes==3);''')
edit('local-launcher.h','done:\n if((parked','done:\n if(resume_abort){record(fd,"pilot_cleanup_quarantined",1);return;}\n if((parked')
edit('CMakeLists.txt','add_executable(vt_attach_kernel attach.c)','add_executable(vt_attach_kernel attach.c ../forward-session.c ../../4b413/generated/edge.c)')
edit('CMakeLists.txt','add_executable(vt_attach_launcher launcher.c io_wrap.c thread_wrap.c)','add_executable(vt_attach_launcher launcher.c io_wrap.c thread_wrap.c ../forward-route.c ../../4b413/generated/vita_host_route.c)')
edit('CMakeLists.txt','target_include_directories(vt_attach_launcher PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})','target_include_directories(vt_attach_launcher PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/../../4b413/generated ${CMAKE_CURRENT_SOURCE_DIR}/../../4b38d ${CMAKE_CURRENT_SOURCE_DIR}/../../4b384)')
edit('CMakeLists.txt','/../fresh-peer68.a','/../fresh-peer69.a')
edit('CMakeLists.txt','add_executable(vt_event_helper ../event_helper.c)','add_executable(vt_event_helper ../pilot69-helper.c)')
print('BG70_GENERATED (same verified Rust archive as BG69)')
