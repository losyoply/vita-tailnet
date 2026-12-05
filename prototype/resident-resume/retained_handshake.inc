/* Integrated network-plane repair stage. No payload commit here.
 * Existing kernel worker owns lease issuance and independent readback. */
#include "../resident-resume/settle_mail.h"
#include "../resident-resume/repair_lease.h"
#include "../resident-resume/retain_repair.h"
#include "../resident-resume/resume_plan.h"
extern int vn_resume_observe(unsigned,ResumeObservation *);
extern uint32_t vt_sleep_refresh_begin(void);
extern void vt_sleep_refresh_end(uint32_t);
static uint32_t retry_wake_finished,repair_word,repair_event,repair_result,repair_started;
static int repair_owner(void){return pid&&get(&phase)==DC_ACTIVE&&!get(&retiring)&&!get(&stop_req)&&!get(&ui_stop_epoch)&&get(&command)==DC_ARM&&!vpin_check(pid)&&!vpin_exit_observed();}
static int repair_time(void){return (uint32_t)(now()-get(&repair_started))<20000u;}
static int repair_live(uint32_t w){return repair_time()&&rl_valid(&repair_word,w,vt_sleep_event(),vt_sleep_inspect()&&!vt_sleep_live(),repair_owner(),0);}
/* Main-thread only: this is a narrow alias/route lease, NOT a transport
 * socket grant. The old io_wrap.c never uses it. */
int vtResumeProbeIo(uint32_t w){int s;ENTER_SYSCALL(s);int rc=caller()&&repair_live(w)?0:-ESTALE;EXIT_SYSCALL(s);return rc;}
int vtResumeProbeDone(uint32_t w,unsigned result,unsigned reserved){int s;ENTER_SYSCALL(s);int rc=ESTALE;
 if(caller()&&w==get(&repair_event)&&!reserved&&result<=RP_REPAIRED&&rl_load(&repair_word)==rl_word(w,RL_CLAIMED)){
  set(&repair_result,repair_live(w)?result:RP_FAILED);rc=rl_move(&repair_word,w,RL_CLAIMED,RL_DONE)?0:ESTALE;
 }
 EXIT_SYSCALL(s);return rc;
}
int vtResumeProbe(void *u,uint32_t cap){int s;ENTER_SYSCALL(s);int rc=EAGAIN;
 if(!caller()||!pid||!u||cap!=sizeof zero){rc=EACCES;goto end;}
 uint32_t w=vt_sleep_event();
 if(get(&retry_wake_finished)==w||get(&ui_stop_epoch)||get(&stop_req)){rc=ESTALE;goto end;}
 if(!repair_owner()||!vt_sleep_inspect()||vt_sleep_live()||w!=get(&repair_event))goto end;
 if(repair_time()&&rl_move(&repair_word,w,RL_OFFERED,RL_CLAIMED)){rc=0;goto end;}
 if(rl_load(&repair_word)!=rl_word(w,RL_DONE)||__atomic_exchange_n(&service_busy,1,__ATOMIC_ACQ_REL))goto end;
 if(!rl_move(&repair_word,w,RL_DONE,RL_CHECKING)){set(&service_busy,0);goto end;}
 int verified=0;uintptr_t x=(uintptr_t)u;
 if((get(&repair_result)==RP_RETAINED||get(&repair_result)==RP_REPAIRED)&&!(x&3u)&&x<=UINTPTR_MAX-cap&&recovery_scratch(u,cap)){
  unsigned idx=0;scratch=u;int q=check_route(RM_LIVE,&idx);scratch=NULL;
  verified=!q&&idx==virt&&virt&&!ksceKernelMemcpyKernelToUser(u,zero,cap)&&repair_owner()&&vt_sleep_event()==w;
 }
 set(&service_busy,0);(void)rl_move(&repair_word,w,RL_CHECKING,verified?RL_VERIFIED:RL_FAILED);rc=verified?1:ESTALE;
end:EXIT_SYSCALL(s);return rc;
}
static int native_observation(uint32_t w,int up){
 uint32_t req=0;ResumeObservation o={.event=w};
 for(unsigned i=0;i<20&&repair_owner()&&vt_sleep_event()==w;i++){req=vt_sleep_refresh_begin();if(req)break;ksceKernelDelayThread(100000);}
 if(!req)return 0;
 int ok=0;for(unsigned i=0;i<60&&repair_owner()&&vt_sleep_event()==w;i++){
  if(vn_resume_observe(virt,&o)&&o.snapshot_valid&&ri_same(&o.expected,&o.first)&&ri_same(&o.first,&o.second)&&o.first.flags==o.second.flags&&o.first.flags==o.shell_flags&&(!up||wl_ready(o.first.flags))){ok=1;break;}
  ksceKernelDelayThread(100000);
 }
 vt_sleep_refresh_end(req);return ok;
}
static void resume_to_offline(uint32_t old){
 sleep_retire_wait();uint32_t w=vt_sleep_event();unsigned settled=SM_READY;int result=0;
 if(w<=old||w>0x7ffffffau||(w&3u)!=2u)goto done;
 for(unsigned i=0;i<30;i++){
  if(w!=vt_sleep_event()||!vt_sleep_inspect()||vpin_exit_observed()||get(&ui_stop_epoch)||get(&command)!=DC_ARM)goto done;
  if(repair_owner()&&!get(&service_busy)&&rm_state(&route_mail.retire)==RM_IDLE){
   settled=sm_settle(&route_mail.live,old,w,p.plan.owner,virt,0);if(settled==SM_CANCELLED)sleep_cancel_word=w;
   if(settled==SM_REJECT)goto done;
   if(rt_drained(&route_mail))break;
  }
  ksceKernelDelayThread(100000);
 }
 if(!virt||!repair_owner()||!rt_drained(&route_mail)||get(&service_busy)||!native_observation(w,0))goto done;
 set(&repair_event,w);set(&repair_result,RP_FAILED);set(&repair_started,(uint32_t)now());set(&repair_word,rl_word(w,RL_OFFERED));
 for(unsigned i=0;i<200;i++){
  uint32_t state=rl_load(&repair_word);
  if(state==rl_word(w,RL_VERIFIED)||state==rl_word(w,RL_FAILED))break;
  if(w!=vt_sleep_event()||!repair_owner())break;
  ksceKernelDelayThread(100000);
 }
 (void)rl_move(&repair_word,w,RL_OFFERED,RL_REVOKED);
 /* An entered user repair/readback must return before resource retirement.
  * A changed wake invalidates its lease immediately, not its ownership. */
 while((rl_load(&repair_word)==rl_word(w,RL_CLAIMED)||rl_load(&repair_word)==rl_word(w,RL_CHECKING))&&!vpin_exit_observed())ksceKernelDelayThread(100000);
 if(rl_load(&repair_word)==rl_word(w,RL_VERIFIED))result=native_observation(w,1);
done:
 (void)cleanup_log("retained_repair_event",w);(void)cleanup_log("retained_repair_result",get(&repair_result));(void)cleanup_log("retained_repair_network_verified",result);
 /* The next stage must reconnect authenticated transports and reconcile
  * channel sequences before commit. Do not deploy this intermediate build. */
}
