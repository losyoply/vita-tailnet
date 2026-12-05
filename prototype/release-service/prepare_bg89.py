"""BG89 candidate: defer same-epoch retirement until underlay recovers.
Never mutate a foreign/unknown route; never claim a full sleep recovery.
BG87 binaries remain untouched. Reuse its unchanged Rust static archive.
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg89';g.mkdir(exist_ok=True)
for f in (p/'generated-bg87').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-87.txt','-89.txt'),('VT87-','VT89-'),('0x87,','0x89,'),('vt_attach_bg87.skprx','vt_attach_bg89.skprx'),('vt_event_bg87.suprx','vt_event_bg89.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
# Publish reconnecting, retain the original intent, service STOP/PROBE while
# waiting, and refresh the watchdog. This is a read-only readiness loop.
edit('pilot70-user.h','int vt_fp_multi_finish(int expected){','''static int m89_wait_retire(void);
int vt_fp_multi_finish(int expected){''')
edit('pilot70-user.h','int clean=pilot_epoch()&&terminal;if(clean&&pilot_route.state==FR_LIVE)clean=!fr_park(&pilot_route,pilot_route.plan.token);','''int clean=pilot_epoch()&&terminal;
 record(pilot_log,"retire_terminal_state",terminal?pilot_msg.len:0);
 if(clean&&pilot_route.state==FR_LIVE){clean=pilot_msg.len==5&&m89_wait_retire();if(clean)clean=!fr_park(&pilot_route,pilot_route.plan.token);}''')
edit('pilot70-user.h','#define VT_MANAGED87 1','#define VT_MANAGED87 1\n#define VT_MANAGED89 1\n#include "../../release-service/managed89-recovery.h"\n#include "../../release-service/recover-route.h"')
edit('pilot70-user.h','static int m86_rearm(void){','''extern int vt_host_route_read_default(HRVita *,Detail *);
static int m89_retire_sample(Detail *out,int commit){
 if(!pilot_epoch()||pilot_armed||pilot_route.state!=FR_LIVE||!pilot_route.plan.count||!pilot_alias(pilot_msg.own,UINT32_MAX))return 0;
 uint32_t wf=0;if(query(pilot_fd,"wlan0",FLAGS,&wf)||(wf&0x41)!=0x41)return 0;
 HRVita *r=pilot_route.routes;Detail prior=r[0].baseline,d={0},last={0};
 for(unsigned i=0;i<pilot_route.plan.count;i++)if(!mr_same(&prior,&r[i].baseline))return 0;
 if(!vt_host_route_read_default(&r[0],&d))return 0;
 for(unsigned i=0;i<pilot_route.plan.count;i++)r[i].baseline=d;
 int ok=1;for(unsigned i=0;ok&&i<pilot_route.plan.count;i++)ok=!vt_host_route_retire_preflight(&r[i]);
 ok=ok&&vt_host_route_read_default(&r[0],&last)&&mr_same(&d,&last)&&pilot_epoch()&&pilot_alias(pilot_msg.own,UINT32_MAX);
 if(!commit||!ok||!mr_same(out,&d))for(unsigned i=0;i<pilot_route.plan.count;i++)r[i].baseline=prior;
 if(commit)return ok&&mr_same(out,&d);
 if(ok){*out=d;}
 return ok;
}
static int m89_wait_retire(void){
 M89Wait wait={0};Detail stable={0};int announced=0;
 for(;;){
  if(!pilot_epoch()||pilot_armed||!m86_heartbeat())return 0;
  m83_proof=0;m83_ip=0;m83.phase=m83.wanted?UI_RECONNECTING:UI_STOPPING;m83_update(0);
  Detail sample={0};int ready=m89_retire_sample(&sample,0);
  if(ready&&(!wait.samples||!mr_same(&stable,&sample))){wait=(M89Wait){0};stable=sample;}
  unsigned action=m89_wait(&wait,sceKernelGetSystemTimeWide(),pilot_epoch(),!pilot_armed,1,ready);
  if(action==M89_READY){if(m89_retire_sample(&stable,1)){record(pilot_log,"deferred_route_ready",1);return 1;}wait=(M89Wait){0};}
  if(action==M89_BLOCK)return 0;
  if(!announced){record(pilot_log,"deferred_route_wait",1);announced=1;}
  sceKernelDelayThread(500000);
 }
}
static int m86_rearm(void){''')
# A stopped plane with an independent positive revocation proof can remain
# resident. Genuine allocator, edge or trace faults still end the worker.
edit('pilot70-kernel.h','ok=p69_state==3&&m78_ready();if(p71_plane.active&&dp_revoke(&p71_plane,p71_ticket()))ok=0;','''ok=((p69_state==3&&m78_ready())||(p69_state==4&&!p71_plane.active))&&!p81_unsafe&&!p77_trace.fault&&!p71_plane.edge.fault&&owned(q->cont,q->a,q->f,q->mac);
    if(p71_plane.active&&dp_revoke(&p71_plane,p71_ticket()))ok=0;
    if(p71_plane.active||p71_plane.channel.active||p71_plane.edge.active)ok=0;''')
# Diagnostics on true terminal faults are retained; preserve explicit intent
# instead of conflating it with manual STOP. No automatic unsafe rearm.
edit('local-launcher.h','vt83_offline(0);break;','''if(m83_initialized){m83_proof=0;m83_ip=0;m83.phase=UI_ERROR;m83_update(1);}record(fd,"managed_terminal_intent",m83.wanted);break;''')
print('BG89_GENERATED: deferred same-epoch cleanup + independent revocation proof')
