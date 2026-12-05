"""BG86: repeat clean, same-wake start/stop; preserve BG83 and BG81.
No weakening of sleep-generation checks. On changed epoch or unknown
ownership the service stops/quarantines; later integrate active wake.
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg86';g.mkdir(exist_ok=True)
for f in (p/'generated-bg83').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-83.txt','-86.txt'),('VT83-','VT86-'),('0x83,','0x86,'),('vt_attach_bg83.skprx','vt_attach_bg86.skprx'),('vt_event_bg83.suprx','vt_event_bg86.suprx'),('release-managed83.a','release-resident86.a')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('pilot70-wire.h','P81_RETIRED=7,','P81_RETIRED=7,P86_HEARTBEAT=8,P86_REARM=9,')
edit('pilot70-kernel.h','static unsigned p70_session,p81_retired;','''static unsigned p70_session,p81_retired;
#include "../../release-service/managed86-lease.h"
static M86Lease p86_lease;''')
edit('pilot70-kernel.h',' if(m.op==P81_RETIRED){',''' if(m.op==P86_HEARTBEAT){
  if(!p69_open||!np_kernel_io()||m.epoch!=np_epoch||m.shell!=0||m.session!=p70_session||p81_unsafe||!m86_touch(&p86_lease,(uint32_t)pid,m.session,ksceKernelGetSystemTimeWide())){rc=ESTALE;goto unlock;}rc=0;goto unlock;}
 if(m.op==P86_REARM){
  unsigned proof=p69_open&&np_kernel_io()&&m.epoch==np_epoch&&m.shell==0&&pid==p69_pid&&p69_same(&m,&p69_plan)&&p69_state==5&&!p81_unsafe&&!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in;
  if(!m86_next(&p86_lease,(uint32_t)pid,m.session,ksceKernelGetSystemTimeWide(),proof)){rc=ESTALE;goto unlock;}
  p70_session=p86_lease.serial;p69_state=0;memset(&p69_plan,0,sizeof p69_plan);rc=0;goto unlock;}
 if(m.op==P81_RETIRED){''')
edit('pilot70-kernel.h','(!m.epoch?(m.shell!=0||m.session!=1):','(!m.epoch?(m.shell!=0||m.session!=p86_lease.serial||p86_lease.pid!=(uint32_t)pid):')
edit('pilot70-kernel.h','p70_session=session;p81_retired=0;','p70_session=session;p86_lease=(M86Lease){.serial=session,.last=ksceKernelGetSystemTimeWide()};p81_retired=0;')
edit('pilot70-kernel.h','for(unsigned i=0;i<60000&&np_kernel_io();i++){','while(np_kernel_io()){')
edit('pilot70-kernel.h','   if(p69_state==1){','   if(!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())){p69_leave();break;}\n   if(p69_state==1){ok=0;memset(&p77_trace,0,sizeof p77_trace);')
edit('pilot70-kernel.h','p69_state=ok?5:4;p69_leave();break;','p69_state=ok?5:4;if(ok){p86_lease.retired=1;record(q->fd,"managed_retired_serial",p70_session);p69_leave();}else{p69_leave();break;}continue;')
edit('pilot70-user.h','&&supervisor.session==pilot_passes+1','')
edit('pilot70-user.h','#include "../../release-service/managed83-vita.h"','''#define VT_MANAGED86 1
#include "../../release-service/managed83-vita.h"
static int m86_heartbeat(void){P69Message m={.op=P86_HEARTBEAT,.epoch=supervisor.native_epoch,.shell=(uint32_t)supervisor.shell_epoch,.session=supervisor.session};if(!pilot_call)return 0;for(unsigned i=0;i<20;i++){int rc=pilot_call(&m,sizeof m);if(!rc)return 1;if(rc!=EAGAIN)return 0;sceKernelDelayThread(3000);}return 0;}
static int m86_rearm(void){if(!pilot_pass||pilot_attempted||pilot_armed||pilot_changed||resume_abort||pilot_route.state!=FR_PARKED||supervisor.session==UINT32_MAX||!nap.event||nap.event()!=(int)supervisor.native_epoch||vtWakeGate()!=supervisor.shell_epoch||!pilot_alias(LOCAL_IP,TEST_MASK))return 0;for(unsigned i=0;i<pilot_route.plan.count;i++)if(vt_host_route_peer_fallback(&pilot_route.routes[i]))return 0;P69Message m=pilot_msg;m.op=P86_REARM;m.len=0;for(unsigned i=0;i<100;i++){int rc=pilot_call(&m,sizeof m);if(!rc){supervisor.session++;memset(&pilot_route,0,sizeof pilot_route);pilot_pass=0;record(pilot_log,"managed_rearm_serial",supervisor.session);return 1;}if(rc!=EAGAIN)return 0;sceKernelDelayThread(3000);}return 0;}
''')
edit('fresh_peer78.h','if(session!=peer_passes+1||session!=supervisor.session','if(session!=supervisor.session')
edit('local-launcher.h',''' if(tx_ok){
  tx_ok=fresh_peer_round(fd,1)&&pilot_pass&&pilot_passes==1;
  vt83_offline(tx_ok&&!resume_abort);
 }
 if(tx_ok)tx_ok=wait_io("\\nio_test_pass=0x00000001\\n",100,0);''',''' if(tx_ok){
  while(nap.event&&nap.event()==(int)supervisor.native_epoch&&vtWakeGate()==supervisor.shell_epoch&&vtBackgroundShouldStop()!=1){
   if(!m86_heartbeat())break;
   int pass=fresh_peer_round(fd,supervisor.session);
   if(pass&&pilot_pass&&!resume_abort&&m86_rearm()){vt83_offline(1);continue;}
   if(!pilot_attempted&&!pilot_armed&&!pilot_changed&&!resume_abort&&vt_io_generation(supervisor.shell_epoch)&&m86_heartbeat()){
    vt83_offline(1);for(unsigned i=0;i<20;i++){sceKernelDelayThread(100000);m83_update(0);}continue;
   }
   vt83_offline(0);break;
  }
  tx_ok=0;
 }''')
print('BG86_GENERATED: same-wake repeat, resident catalogue, owner lease')
