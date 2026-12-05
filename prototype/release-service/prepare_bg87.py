"""BG87: retry authenticated session faults after independently proved
retirement. Preserve user intent, never bypass current-map validation.
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg87';g.mkdir(exist_ok=True)
for f in (p/'generated-bg86').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-86.txt','-87.txt'),('VT86-','VT87-'),('0x86,','0x87,'),('vt_attach_bg86.skprx','vt_attach_bg87.skprx'),('vt_event_bg86.suprx','vt_event_bg87.suprx'),('release-resident86.a','release-resident87.a')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('pilot70-user.h','static int p81_cleanup,p81_wake=-1,p81_shell=-1;','static int p81_cleanup,p81_wake=-1,p81_shell=-1;\nstatic unsigned pilot_clean_retired;')
edit('pilot70-user.h','record(pilot_log,"pilot_routes_restored",clean);pilot_pass=expected&&received&&terminal&&pilot_msg.len==5&&clean;if(!clean)resume_abort=1;record(pilot_log,"pilot_system_pass",pilot_pass);if(pilot_pass){pilot_passes++;pilot_attempted=pilot_changed=0;record(pilot_log,"pilot_session_pass",pilot_passes);}return pilot_pass?0:-1;', '''record(pilot_log,"pilot_routes_restored",clean);pilot_clean_retired=clean&&terminal&&pilot_msg.len==5&&pilot_route.state==FR_PARKED;pilot_pass=expected&&received&&pilot_clean_retired;if(!clean)resume_abort=1;record(pilot_log,"pilot_clean_retired",pilot_clean_retired);record(pilot_log,"pilot_system_pass",pilot_pass);if(pilot_clean_retired){pilot_attempted=pilot_changed=0;}if(pilot_pass){pilot_passes++;record(pilot_log,"pilot_session_pass",pilot_passes);}return pilot_pass?0:-1;''')
edit('pilot70-user.h','if(!pilot_pass||pilot_attempted','if(!pilot_clean_retired||pilot_attempted')
edit('pilot70-user.h','pilot_pass=0;record(pilot_log,"managed_rearm_serial"','pilot_pass=0;pilot_clean_retired=0;record(pilot_log,"managed_rearm_serial"')
edit('pilot70-user.h','#define VT_MANAGED86 1','#define VT_MANAGED86 1\n#define VT_MANAGED87 1\n#include "../../release-service/managed87-retry.h"')
edit('pilot70-user.h','if(rc!=EAGAIN)return 0;sceKernelDelayThread(3000);}return 0;}\nstatic int m86_rearm', 'if(rc!=EAGAIN){record(pilot_log,"managed_heartbeat_rc",rc);return 0;}sceKernelDelayThread(3000);}record(pilot_log,"managed_heartbeat_busy",1);return 0;}\nstatic int m86_rearm')
edit('fresh_peer78.h','static int peer_gate=-1,peer_active,peer_native=-1;','static int peer_gate=-1,peer_active,peer_native=-1;\nstatic unsigned peer_transport_retired;')
edit('fresh_peer78.h','static int fresh_peer_round(SceUID fd,unsigned session){','static int fresh_peer_round(SceUID fd,unsigned session){\n peer_transport_retired=0;')
edit('fresh_peer78.h','int retired=live&&vt_io_generation(peer_gate);','int retired=live&&vt_io_generation(peer_gate);peer_transport_retired=retired;')
edit('pilot70-user.h','for(unsigned i=0;i<pilot_route.plan.count;i++)if(vt_host_route_peer_fallback(&pilot_route.routes[i]))return 0;P69Message m=pilot_msg;', 'unsigned routes=1;for(unsigned i=0;i<pilot_route.plan.count;i++)if(vt_host_route_peer_fallback(&pilot_route.routes[i]))routes=0;if(m87_decide(m83.wanted,pilot_clean_retired,routes,pilot_alias(LOCAL_IP,TEST_MASK),nap.event&&nap.event()==(int)supervisor.native_epoch&&vtWakeGate()==supervisor.shell_epoch,peer_transport_retired)==M87_BLOCK)return 0;P69Message m=pilot_msg;')
edit('local-launcher.h','''   int pass=fresh_peer_round(fd,supervisor.session);
   if(pass&&pilot_pass&&!resume_abort&&m86_rearm()){vt83_offline(1);continue;}
   if(!pilot_attempted&&!pilot_armed&&!pilot_changed&&!resume_abort&&vt_io_generation(supervisor.shell_epoch)&&m86_heartbeat()){
    vt83_offline(1);for(unsigned i=0;i<20;i++){sceKernelDelayThread(100000);m83_update(0);}continue;
   }''','''   (void)fresh_peer_round(fd,supervisor.session);
   if(peer_transport_retired&&pilot_clean_retired&&!resume_abort&&m86_rearm()){
    m87_retry_ready();record(fd,"managed_restart_intent",m83.wanted);for(unsigned i=0;i<20;i++){sceKernelDelayThread(100000);m83_update(0);}continue;
   }
   if(!pilot_clean_retired&&!pilot_attempted&&!pilot_armed&&!pilot_changed&&!resume_abort&&peer_transport_retired&&m86_heartbeat()){
    m87_retry_ready();for(unsigned i=0;i<20;i++){sceKernelDelayThread(100000);m83_update(0);}continue;
   }''')
print('BG87_GENERATED: strict control refresh + clean retry without losing user intent')
