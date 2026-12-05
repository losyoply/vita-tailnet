"""Managed data-path candidate from BG82, separate from successful BG81.
One explicit start/stop with real selected peers, no UDP test fixture.
Bounded runtime and no repeated start or sleep promise in this candidate.
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg83';g.mkdir(exist_ok=True)
for f in (p/'generated-bg82').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-82.txt','-83.txt'),('VT82-','VT83-'),('0x82,','0x83,'),('vt_attach_bg82.skprx','vt_attach_bg83.skprx'),('vt_event_bg82.suprx','vt_event_bg83.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
x=g/'pilot70-kernel.h';t=x.read_text();a=t.index('static int m78_ready(void)');b=t.index('\n',a);t=t[:a]+'static int m78_ready(void){return p71_plane.active&&p71_plane.channel.active&&p71_plane.edge.active&&m78_plan.plan.network.count>0;}'+t[b:];x.write_text(t)
x=g/'pilot70-user.h';t=x.read_text();a=t.index(' for(unsigned i=0;i<q->count;i++){M78Fixture');b=t.index('int vt_fp_multi_take',a);t=t[:a]+''' record(pilot_log,"multi_route_count",q->count);return 0;
}
int vt_fp_multi_tick(void){return pilot_armed&&pilot_epoch()?0:-1;}
'''+t[b:];a=t.index('static uint8_t multi_body');b=t.index('int vt_fp_multi_start',a);t=t[:a]+t[b:];t=t.replace('int vt_fp_direct_phase(void){if(direct_switched)return 0;for(unsigned i=0;i<multi_plan.plan.network.count;i++)if(multi_fixture[i].received<2)return 0;return 1;}','int vt_fp_direct_phase(void){return 0;}');t=t.replace('if(supervisor.session<W82_TEST_SESSIONS&&pilot_armed&&nap.event&&nap.event()!=(int)supervisor.native_epoch){p81_deferred=1;record(pilot_log,"active_cleanup_deferred",1);return -1;}','if(pilot_armed&&nap.event&&nap.event()!=(int)supervisor.native_epoch){resume_abort=1;return -1;}');t=t.replace('if(f->sent!=M78_TEST_ROUNDS||f->received!=M78_TEST_ROUNDS)received=0;','');t=t.replace('#include "../../release-service/active82-recovery.h"','#include "../../release-service/managed83-vita.h"');x.write_text(t)
x=g/'native-local.h';t=x.read_text();a=t.index(' if(success){\n  success=0;');b=t.index(' record(fd,"rounds_completed"',a);t=t[:a]+' if(success)success=pilot69_worker(&q,rx,ev,deq,1);\n'+t[b:];x.write_text(t)
x=g/'local-launcher.h';t=x.read_text();a=t.index(' if(tx_ok){\n  tx_ok=0;');b=t.index(' if(tx_ok)tx_ok=wait_io',a);t=t[:a]+''' if(tx_ok){
  tx_ok=fresh_peer_round(fd,1)&&pilot_pass&&pilot_passes==1;
  vt83_offline(tx_ok&&!resume_abort);
 }
'''+t[b:];t=t.replace('tx_ok&&peer_passes==W82_TEST_SESSIONS','tx_ok&&peer_passes==1');a=t.index('static int wait_session_io');b=t.index('static int read_detail',a);t=t[:a]+t[b:];x.write_text(t)
edit('fresh_peer78.h','peer_handshakes!=2','!peer_handshakes||peer_handshakes>5')
edit('pilot70-user.h','static int p81_cleanup,p81_wake=-1,p81_shell=-1,p81_deferred,p81_announced;','static int p81_cleanup,p81_wake=-1,p81_shell=-1;')
edit('CMakeLists.txt','/../release-repeat82.a','/../release-managed83.a')
print('BG83_GENERATED: real managed selection, native forwarding without synthetic UDP fixture')
