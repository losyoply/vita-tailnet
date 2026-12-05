"""Isolated layout-v2 successor. Preserve original driver/child artifacts.
Same-owner restart only, never attach another native interface in one boot.
Requires matched core acknowledgement and CLI before hardware deployment.
"""
from pathlib import Path
import shutil

root=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
src=root/'generated-bg91-layout-v2'
dst=root/'generated-bg91-manual-retire'
dst.mkdir(exist_ok=True)
for f in src.iterdir():
    if f.is_file(): shutil.copyfile(f,dst/f.name)

def edit(file,old,new):
    p=dst/file;s=p.read_text()
    assert s.count(old)==1,(file,old[:100],s.count(old))
    p.write_text(s.replace(old,new))

edit('launcher.c','static int resume_abort,control_retired;', '''static int resume_abort,control_retired;
static unsigned mr95_ticket;
static int mr95_cleanup_active;
#include "../../release-service/manual-retire-policy.h"
static int mr95_same_owner(void){return nap.event&&mr95_cleanup(vtBackgroundShouldStop()==1,1,nap.event(),(int)supervisor.native_epoch,vtWakeGate(),supervisor.shell_epoch);}
''')
edit('launcher.c','if(ticket>0){supervisor=', 'if(ticket>0){mr95_ticket=(unsigned)ticket;supervisor=')
edit('launcher.c','if(ticket>0)(void)vtBackgroundHandoff(4,(unsigned)ticket);','/* A loaded native descriptor cannot be detached this boot. Do not release\n  * the launch reservation after entering the resident fixture. */\n if(ticket>0&&!mr95_resident_entered)(void)vtBackgroundHandoff(4,(unsigned)ticket);')
edit('launcher.c','static unsigned mr95_ticket;', 'static unsigned mr95_ticket,mr95_resident_entered;')
edit('launcher.c','if(promoted)rc=fixture();','if(promoted){mr95_resident_entered=1;rc=fixture();}')
edit('fresh_peer78.h','int retired=live&&vt_io_generation(peer_gate);','int retired=(live||mr95_same_owner())&&vt_io_generation(peer_gate);')
edit('pilot70-user.h','if(p81_cleanup)return nap.event&&nap.event()==p81_wake&&vtWakeGate()==p81_shell&&vtBackgroundShouldStop()!=1;', 'if(p81_cleanup)return nap.event&&nap.event()==p81_wake&&vtWakeGate()==p81_shell&&(vtBackgroundShouldStop()!=1||(mr95_cleanup_active&&mr95_same_owner()));')
edit('pilot70-user.h','int vt_fp_multi_finish(int expected){','static int mr95_finish_native(int expected){')
edit('pilot70-user.h','\n#define VT_MANAGED86 1', '''
int vt_fp_multi_finish(int expected){
 if(!mr95_same_owner())return mr95_finish_native(expected);
 /* Rust has stopped the relay; only the exact same-owner stop path gets
  * temporary native cleanup admission, never ordinary packet admission. */
 mr95_cleanup_active=1;p81_cleanup=1;p81_wake=(int)supervisor.native_epoch;p81_shell=supervisor.shell_epoch;
 int rc=mr95_finish_native(expected);p81_cleanup=0;mr95_cleanup_active=0;return rc;
}
#define VT_MANAGED86 1''')
edit('pilot70-user.h','M89Wait wait={0};Detail stable={0};int announced=0;', 'M89Wait wait={0};Detail stable={0};int announced=0;uint64_t stop_at=sceKernelGetSystemTimeWide();')
edit('pilot70-user.h','if(!pilot_epoch()||pilot_armed||!m86_heartbeat())return 0;', 'if(!pilot_epoch()||pilot_armed||!m86_heartbeat()||(mr95_cleanup_active&&sceKernelGetSystemTimeWide()-stop_at>=12000000ull))return 0;')
edit('managed91-wake.h','m90_action(m90_same_epoch(),0,peer_transport_retired&&p90_retire_pending', 'm90_action(m90_same_epoch()||(mr95_cleanup_active&&mr95_same_owner()),0,peer_transport_retired&&p90_retire_pending')
edit('pilot70-user.h','static SceUID m90_main_tid;', '''/* Explicit request only. Remain the same child and retain the native
 * descriptor: the cold launcher cannot attach it twice per boot. */
static int mr95_recycle(void){
 if(!mr95_same_owner()||resume_abort||peer_active||!vt_io_generation(supervisor.shell_epoch))return 0;
 if(m83_initialized){m83.wanted=0;m83_proof=0;m83_ip=0;m83.phase=UI_STOPPING;}
 mr95_cleanup_active=1;
 if(pilot_attempted&&pilot_armed&&!p90_retire_pending){
  p81_cleanup=1;p81_wake=(int)supervisor.native_epoch;p81_shell=supervisor.shell_epoch;
  (void)mr95_finish_native(0);p81_cleanup=0;
 }
 peer_transport_retired=1;
 if(p90_retire_pending&&!m90_retire_same()){mr95_cleanup_active=0;return 0;}
 mr95_cleanup_active=0;
 if(!mr95_parked(!peer_active,mr95_same_owner(),peer_transport_retired,pilot_armed,pilot_changed,pilot_attempted,resume_abort,pilot_alias(LOCAL_IP,TEST_MASK),m86_heartbeat()))return 0;
 /* Rearm only the native session, never a second kernel descriptor. */
 if(pilot_clean_retired&&!m86_rearm())return 0;
 if(!mr95_same_owner()||vtBackgroundHandoff(6,mr95_ticket)!=0)return 0;
 if(m83_initialized){m83.wanted=0;m83.started=0;m83.phase=UI_OFF;m83_update(1);}
 record(pilot_log,"manual_recycle_pass",supervisor.session);return 1;
}
static SceUID m90_main_tid;''')
# m86_rearm is defined below; declare it before the new helper.
edit('pilot70-user.h','static int mr95_recycle(void){','static int m86_rearm(void);\nstatic int mr95_recycle(void){')
edit('local-launcher.h','  while(vtBackgroundShouldStop()!=1){','  for(;;){\n   if(vtBackgroundShouldStop()==1){if(mr95_recycle())continue;record(fd,"manual_recycle_blocked",1);break;}')
edit('local-launcher.h','   (void)fresh_peer_round(fd,supervisor.session);','   (void)fresh_peer_round(fd,supervisor.session);\n   if(vtBackgroundShouldStop()==1)continue;')
edit('local-launcher.h','if(!m90_underlay_wait(fd,idx,wifi_index)){if(!resume_abort)continue;break;}','if(!m90_underlay_wait(fd,idx,wifi_index)){if(vtBackgroundShouldStop()==1||!resume_abort)continue;break;}')
# A timed-out lease retires an active plane, but does not destroy a proven
# empty native worker. Its existing owner may later request/rearm it.
edit('pilot70-kernel.h','#include "../../release-service/managed86-lease.h"','#include "../../release-service/managed86-lease.h"\n#include "../../release-service/manual-retire-policy.h"')
edit('pilot70-kernel.h','if(m.op==P69_START){if(p69_state','if(m.op==P69_START){if(!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())||p69_state')
edit('pilot70-kernel.h','if(p69_state!=2){p77_phase_busy++;','if(p69_state!=2||!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())){p77_phase_busy++;')
edit('pilot70-kernel.h','if(!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())){p69_leave();break;}', '''unsigned lease_action=mr95_lease(m86_live(&p86_lease,ksceKernelGetSystemTimeWide()),p69_state,!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in,p81_unsafe);
   if(lease_action==MR95_BLOCK){p69_leave();break;}
   if(lease_action==MR95_PARK){p69_leave();ksceKernelDelayThread(100000);continue;}
   if(lease_action==MR95_RETIRE){p69_state=3;record(q->fd,"manual_lease_retire",p70_session);}''')
# The previous packet admission check is unchanged for live sessions.
print('MANUAL_RETIRE_GENERATED')
