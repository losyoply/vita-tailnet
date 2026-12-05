/* Integration stage 1: same-session observations BEFORE stop, with normal
 * payload admission closed. Only the owning main thread can claim the
 * read-only route probe. No owner generation change in this candidate. */
#include "../resident-resume/resume_plan.h"
#include "../resident-resume/probe_barrier.h"
extern int vn_resume_observe(unsigned,ResumeObservation *);
extern uint32_t vt_sleep_refresh_begin(void);
extern void vt_sleep_refresh_end(uint32_t);
static uint32_t probe_word,probe_route,probe_grant,probe_at,probe_checked,probe_healthy,probe_finished;
static int probe_eligible(void){return get(&phase)==DC_ACTIVE&&!get(&stop_req)&&!get(&ui_stop_epoch)&&get(&command)==DC_ARM&&!vpin_check(pid)&&!get(&retiring);}
/* Scoped shadow check: ordinary kernel payload remains closed. The child
 * may exercise its existing authenticated transport sockets only during
 * this bounded window. No kernel owner/event renewal is performed. */
static int probe_window(uint32_t w){return w&&w==get(&probe_grant)&&w==vt_sleep_event()&&vt_sleep_inspect()&&!vt_sleep_live()&&probe_eligible()&&(uint32_t)(now()-get(&probe_at))<8000u;}
int vtResumeProbeIo(uint32_t w){
 int s;ENTER_SYSCALL(s);int rc=-EACCES;
 SceUID cp=ksceKernelGetProcessId();char t[32]={0};
 if(cp>0&&(uint32_t)cp==pid&&ksceKernelSysrootGetProcessTitleId(cp,t,sizeof t)>=0&&!memcmp(t,"VTBG00004",10)){
  rc=probe_window(w)?0:(w==vt_sleep_event()&&vt_sleep_inspect()&&!vt_sleep_live()&&get(&probe_finished)!=w&&probe_eligible()?-EAGAIN:-ESTALE);
 }
 EXIT_SYSCALL(s);return rc;
}
int vtResumeProbeDone(uint32_t w,unsigned checked,unsigned healthy){
 int s;ENTER_SYSCALL(s);int rc=ESTALE;
 if(caller()&&probe_window(w)&&!(checked&~RR_TRANSPORT_ALL)&&!(healthy&~checked)){
  set(&probe_checked,checked);set(&probe_healthy,healthy);
  uint32_t expected=w;rc=__atomic_compare_exchange_n(&probe_grant,&expected,0,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)?0:ESTALE;
 }
 EXIT_SYSCALL(s);return rc;
}
int vtResumeProbe(void *u,uint32_t cap){
 int s;ENTER_SYSCALL(s);int rc=EAGAIN;
 uint32_t w=vt_sleep_event();
 if(!caller()||!pid||!u||cap!=sizeof zero){rc=EACCES;goto end;}
 if(!vt_sleep_inspect()||vt_sleep_live()||!probe_eligible()||!rt_drained(&route_mail))goto end;
 if(probe_window(w)){rc=0;goto end;}
 if(__atomic_exchange_n(&service_busy,1,__ATOMIC_ACQ_REL))goto end;
 if(!pb_move(&probe_word,w,PB_POSTED,PB_BUSY)){set(&service_busy,0);goto end;}
 unsigned result=RR_ROUTE_UNKNOWN;
 uintptr_t x=(uintptr_t)u;
 if(!(x&3u)&&x<=UINTPTR_MAX-cap){
  SceUID a=ksceKernelFindProcMemBlockByAddr(pid,u,0),b=ksceKernelFindProcMemBlockByAddr(pid,(const void *)(x+cap-1),0);
  if(a>=0&&a==b&&!ksceKernelMemcpyKernelToUser(u,zero,cap)&&probe_eligible()&&vt_sleep_event()==w){
   /* Reuse the validated read-only query path. Separate probe failures
    * from retirement diagnostics; the normal service is excluded. */
   uint32_t oldq=get(&diag_query),oldrc=get(&diag_query_rc),oldr=get(&diag_route);
   unsigned idx=0;scratch=u;int qr=check_route(RM_LIVE,&idx);scratch=NULL;
   set(&diag_query,oldq);set(&diag_query_rc,oldrc);set(&diag_route,oldr);
   if(!qr&&idx==virt&&virt&&!ksceKernelMemcpyKernelToUser(u,zero,cap)&&probe_eligible()&&vt_sleep_inspect()&&vt_sleep_event()==w)result=RR_ROUTE_EXACT;
  }
 }
 set(&probe_route,result);set(&service_busy,0);(void)pb_move(&probe_word,w,PB_BUSY,PB_DONE);rc=EAGAIN;
end: EXIT_SYSCALL(s);return rc;
}
static void resume_probe_body(uint32_t event){
 /* Wait for real network readiness, not a fixed time after waking. */
 while(!vt_sleep_inspect()&&probe_eligible())ksceKernelDelayThread(100000);
 uint32_t w=vt_sleep_event();
 if(w<event||!probe_eligible()||!vt_sleep_inspect()||!virt||!rt_drained(&route_mail)||get(&service_busy))return;
 ResumeObservation obs={.event=w,.ready_event=w,.owner_alive=1,.operations_drained=1,.underlay_generation=1,.transport_required=RR_TRANSPORT_ALL};
 uint32_t req=0;
 for(unsigned i=0;i<20&&probe_eligible()&&vt_sleep_event()==w;i++){
  req=vt_sleep_refresh_begin();if(req)break;ksceKernelDelayThread(100000);
 }
 if(!req)return;
 for(unsigned i=0;i<60&&probe_eligible()&&vt_sleep_event()==w;i++){
  if(vn_resume_observe(virt,&obs))break;
  ksceKernelDelayThread(100000);
 }
 vt_sleep_refresh_end(req);
 if(!obs.snapshot_valid||!probe_eligible()||vt_sleep_event()!=w)return;
 set(&probe_route,RR_ROUTE_UNKNOWN);
 if(!pb_post(&probe_word,w))return;
 for(unsigned i=0;i<40&&pb_load(&probe_word)==pb_word(w,PB_POSTED)&&probe_eligible()&&vt_sleep_event()==w;i++)ksceKernelDelayThread(100000);
 (void)pb_move(&probe_word,w,PB_POSTED,PB_CANCELLED);
 /* Child may have claimed immediately before cancellation. Wait for its
  * reply; do not recycle the pinned buffer or retire underneath it. */
 while(pb_load(&probe_word)==pb_word(w,PB_BUSY))ksceKernelDelayThread(100000);
 obs.routes=get(&probe_route);obs.underlay_same=obs.routes==RR_ROUTE_EXACT;
 obs.now_ms=now();obs.event=vt_sleep_event();obs.ready_event=vt_sleep_inspect()?obs.event:0;
 obs.stop_requested=get(&ui_stop_epoch)!=0||get(&command)==DC_STOP;obs.owner_alive=!vpin_check(pid);
 ResumePlan decision={0};ResumeDecision d=rr_decide(&decision,&obs);
 (void)cleanup_log("resume_probe_event",w);(void)cleanup_log("resume_probe_routes",obs.routes);(void)cleanup_log("resume_probe_flags",obs.shell_flags);(void)cleanup_log("resume_probe_action",d.action);
 /* Do not grant socket inspection on an unknown route or lost descriptor.
  * Explicit checks distinguish missing transport evidence from stale
  * native evidence (both would otherwise return RR_PROBE). */
 if(d.action==RR_PROBE&&obs.event==w&&obs.routes==RR_ROUTE_EXACT&&obs.snapshot_valid&&
    wl_fresh(obs.now_ms,obs.sampled_ms)&&ri_same(&obs.expected,&obs.first)&&ri_same(&obs.first,&obs.second)&&
    wl_ready(obs.first.flags)&&obs.first.flags==obs.second.flags&&obs.first.flags==obs.shell_flags&&probe_eligible()){
  set(&probe_checked,0);set(&probe_healthy,0);set(&probe_at,(uint32_t)now());set(&probe_grant,w);
  while(probe_window(w))ksceKernelDelayThread(100000);
  set(&probe_grant,0);
  (void)cleanup_log("resume_transport_checked",get(&probe_checked));(void)cleanup_log("resume_transport_healthy",get(&probe_healthy));
 }
 /* Deliberately retain original retirement path until hardware evidence
  * proves the synchronized checks and a real commit is implemented. */
}
static void resume_probe(uint32_t event){
 resume_probe_body(event);
 /* Release waiters even if native or route evidence was missing. */
 set(&probe_grant,0);set(&probe_finished,vt_sleep_event());
}
