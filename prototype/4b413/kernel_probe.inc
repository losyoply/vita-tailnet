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
static unsigned preflight_stage,preflight_owner,preflight_mail,preflight_samples;
static unsigned preflight_exit,preflight_old,preflight_first,preflight_command,preflight_stop,preflight_phase;
static uint32_t probe_calls,probe_first_event,probe_last_rc,probe_last_owner;
extern unsigned vn_resume_detail(unsigned);
extern int vn_resume_link(uint32_t,unsigned);
static int resume_link_result;
static unsigned owner_mask(void){return (!pid?1u:0u)|(get(&phase)!=DC_ACTIVE?2u:0u)|(get(&retiring)?4u:0u)|(get(&stop_req)?8u:0u)|(get(&ui_stop_epoch)?16u:0u)|(get(&command)!=DC_ARM?32u:0u)|(vpin_check(pid)?64u:0u)|(vpin_exit_observed()?128u:0u);}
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
 if(!get(&probe_calls))set(&probe_first_event,vt_sleep_event());
 set(&probe_calls,get(&probe_calls)+1u);set(&probe_last_owner,owner_mask());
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
end:set(&probe_last_rc,(uint32_t)rc);EXIT_SYSCALL(s);return rc;
}
static int native_observation(uint32_t w,int up){
 uint32_t req=0;ResumeObservation o={.event=w};
 for(unsigned i=0;i<20&&repair_owner()&&vt_sleep_event()==w;i++){req=vt_sleep_refresh_begin();if(req)break;ksceKernelDelayThread(100000);}
 if(!req){preflight_stage=4;return 0;}preflight_stage=5;
 int ok=0;for(unsigned i=0;i<60&&repair_owner()&&vt_sleep_event()==w;i++){
  preflight_samples++;if(vn_resume_observe(virt,&o)&&o.snapshot_valid&&ri_same(&o.expected,&o.first)&&ri_same(&o.first,&o.second)&&o.first.flags==o.second.flags&&o.first.flags==o.shell_flags&&(!up||wl_ready(o.first.flags))){ok=1;break;}
  ksceKernelDelayThread(100000);
 }
 vt_sleep_refresh_end(req);if(ok)preflight_stage=6;return ok;
}
#include "../resident-resume/resume_commit.h"
#include "../resident-resume/channel_resume.h"
extern int vl_resume_sync(uint32_t,ChannelResume *);
extern int vn_resume_payload(uint32_t,unsigned);
extern int dw_resume_scope(unsigned,uint64_t);
static ChannelResume resume_channel;
static uint32_t commit_state,commit_start,commit_event;
static uint64_t commit_sample;
static int commit_live(uint32_t w){return w==get(&commit_event)&&rc_live(w,vt_sleep_event(),repair_owner(),vt_sleep_inspect()&&!vt_sleep_live(),(uint32_t)(now()-get(&commit_start))>=120000u);}
/* Existing main owner only, fixed scratch ABI. ACK is not payload
 * authority: worker independently rechecks native state before commit. */
int vtResumeChannel(uint32_t w,unsigned op,void *u,uint32_t cap){
 int s;ENTER_SYSCALL(s);int rc=ESTALE;
 if(!caller()||w!=get(&repair_event)||w!=vt_sleep_event()||!repair_owner())goto out;
 if(op==RC_STATUS){unsigned st=get(&commit_state);rc=st==RC_COMMITTED&&w==get(&commit_event)&&vt_sleep_live()?0:st==RC_FAILED||get(&retry_wake_finished)==w?ESTALE:EAGAIN;goto out;}
 if(op==RC_ABORT){if(w==get(&commit_event)){(void)rc_move(&commit_state,RC_CLAIMED,RC_FAILED);(void)rc_move(&commit_state,RC_READY,RC_FAILED);}rc=0;goto out;}
 if(!commit_live(w)){rc=get(&commit_state)==RC_FAILED||get(&retry_wake_finished)==w?ESTALE:EAGAIN;goto out;}
 if(op==RC_CHECK){rc=get(&commit_state)==RC_CLAIMED?0:ESTALE;goto out;}
 if(op==RC_TAKE){
  if(get(&commit_state)!=RC_READY){rc=EAGAIN;goto out;}
  if(!u||cap!=sizeof resume_channel||ksceKernelMemcpyKernelToUser(u,&resume_channel,cap)||!commit_live(w))goto out;
  rc=rc_move(&commit_state,RC_READY,RC_CLAIMED)?0:ESTALE;goto out;
 }
 if(op!=RC_ACCEPT||get(&commit_state)!=RC_CLAIMED||!u||cap!=sizeof zero||__atomic_exchange_n(&service_busy,1,__ATOMIC_ACQ_REL))goto out;
 if(recovery_scratch(u,cap)&&commit_live(w)){
  unsigned idx=0;scratch=u;uint64_t sampled=now();int q=check_route(RM_LIVE,&idx);scratch=NULL;
  if(!q&&idx==virt&&!ksceKernelMemcpyKernelToUser(u,zero,cap)&&commit_live(w)){
   commit_sample=sampled;rc=rc_move(&commit_state,RC_CLAIMED,RC_ACK)?0:ESTALE;
  }
 }
 set(&service_busy,0);
out:EXIT_SYSCALL(s);return rc;
}
static int resume_to_offline(uint32_t old){
 preflight_stage=1;preflight_samples=0;resume_link_result=0;preflight_exit=0;preflight_old=old;preflight_first=vt_sleep_event();
 sleep_retire_wait();uint32_t w=vt_sleep_event();unsigned settled=SM_READY;int result=0;set(&commit_state,RC_IDLE);set(&commit_event,w);
 if(w<=old||w>0x7ffffffau||(w&3u)!=2u){preflight_exit=1;goto done;}
 for(unsigned i=0;i<100;i++){
  preflight_owner=owner_mask();preflight_command=get(&command);preflight_stop=get(&ui_stop_epoch);preflight_phase=get(&phase);
  if(vpin_exit_observed()){preflight_exit=2;goto done;}
  if(get(&ui_stop_epoch)){preflight_exit=3;goto done;}
  if(get(&command)!=DC_ARM){preflight_exit=4;goto done;}
  /* Multiple power notifications may replace a READY epoch before
   * any repair lease is issued. Re-sample the latest ready generation. */
  if(w!=vt_sleep_event()||!vt_sleep_inspect()){
   sleep_retire_wait();w=vt_sleep_event();set(&commit_event,w);
   if(w<=old||w>0x7ffffffau||(w&3u)!=2u){preflight_exit=5;goto done;}
   continue;
  }
  if(repair_owner()&&!get(&service_busy)&&rm_state(&route_mail.retire)==RM_IDLE){
   settled=sm_settle(&route_mail.live,old,w,p.plan.owner,virt,0);if(settled==SM_CANCELLED)sleep_cancel_word=w;
   if(settled==SM_REJECT){preflight_exit=6;preflight_stage=8;preflight_mail=rm_state(&route_mail.live)|(rm_state(&route_mail.retire)<<8);goto done;}
   if(rt_drained(&route_mail))break;
  }
  ksceKernelDelayThread(100000);
 }
 preflight_stage=2;preflight_owner=owner_mask();preflight_mail=rm_state(&route_mail.live)|(rm_state(&route_mail.retire)<<8)|(get(&service_busy)?0x10000u:0u);
 if(!virt||!repair_owner()||!rt_drained(&route_mail)||get(&service_busy)){preflight_exit=7;goto done;}
 preflight_stage=3;if(!native_observation(w,0)){preflight_exit=8;goto done;}
 preflight_stage=7;
 set(&repair_event,w);set(&repair_result,RP_FAILED);set(&repair_started,(uint32_t)now());set(&repair_word,rl_word(w,RL_OFFERED));
 uint32_t link_sample=0;unsigned link_sample_tick=0;
 for(unsigned i=0;i<200;i++){
  uint32_t state=rl_load(&repair_word);
  if(state==rl_word(w,RL_VERIFIED)||state==rl_word(w,RL_FAILED))break;
  if(w!=vt_sleep_event()||!repair_owner()||!repair_time())break;
  if(!resume_link_result&&state==rl_word(w,RL_CLAIMED)){
   /* Reporter needs a sustained request across its 1s polling interval
    * and three-sample settle. Refresh the bounded window, not each poll. */
   if(link_sample&&i-link_sample_tick>=50){vt_sleep_refresh_end(link_sample);link_sample=0;}
   if(!link_sample){link_sample=vt_sleep_refresh_begin();link_sample_tick=i;}
   if(link_sample&&repair_live(w))resume_link_result=vn_resume_link(w,virt);
   if(resume_link_result){vt_sleep_refresh_end(link_sample);link_sample=0;if(resume_link_result<0)break;}
  }
  ksceKernelDelayThread(100000);
 }
 if(link_sample)vt_sleep_refresh_end(link_sample);
 (void)rl_move(&repair_word,w,RL_OFFERED,RL_REVOKED);
 /* An entered user repair/readback must return before resource retirement.
  * A changed wake invalidates its lease immediately, not its ownership. */
 while((rl_load(&repair_word)==rl_word(w,RL_CLAIMED)||rl_load(&repair_word)==rl_word(w,RL_CHECKING))&&!vpin_exit_observed())ksceKernelDelayThread(100000);
 if(rl_load(&repair_word)==rl_word(w,RL_VERIFIED)&&resume_link_result>=0)result=native_observation(w,1);
 if(!result||!repair_owner()||vt_sleep_event()!=w)goto done;
 if(vl_resume_sync(w,&resume_channel))goto done;
 set(&commit_start,(uint32_t)now());set(&commit_state,RC_READY);
 while(commit_live(w)){
  unsigned state=get(&commit_state);if(state==RC_ACK||state==RC_FAILED)break;
  ksceKernelDelayThread(100000);
 }
 if(get(&commit_state)!=RC_ACK||!commit_live(w))goto done;
 /* No writer is outstanding after the ACK. Fresh driver evidence was
  * sampled before the transport dial; verify again now. */
 for(unsigned i=0;get(&service_busy)&&i<100;i++)ksceKernelDelayThread(1000);
 if(get(&service_busy)||!native_observation(w,1)||!commit_live(w)||!vn_resume_payload(w,virt)||!dw_resume_scope(virt,commit_sample))goto done;
 set(&beat,(uint32_t)now());
 if(!repair_owner()||vt_sleep_event()!=w||!vt_sleep_claim()||vt_sleep_event()!=w)goto done;
 set(&commit_state,RC_COMMITTED);publish_status(BS_CONNECTED);return 1;
done:
 /* Terminal generation is published before log/cleanup; pending callers
  * must not race a failed worker into a second recovery attempt. */
 set(&retry_wake_finished,w);
 (void)cleanup_log("resume_preflight_exit",preflight_exit);(void)cleanup_log("resume_preflight_old",preflight_old);(void)cleanup_log("resume_preflight_first",preflight_first);
 (void)cleanup_log("resume_preflight_command",preflight_command);(void)cleanup_log("resume_preflight_stop",preflight_stop);(void)cleanup_log("resume_preflight_phase",preflight_phase);
 (void)cleanup_log("resume_probe_calls",get(&probe_calls));(void)cleanup_log("resume_probe_first_event",get(&probe_first_event));(void)cleanup_log("resume_probe_last_rc",get(&probe_last_rc));(void)cleanup_log("resume_probe_last_owner",get(&probe_last_owner));
 (void)cleanup_log("resume_preflight_stage",preflight_stage);(void)cleanup_log("resume_preflight_owner",preflight_owner);(void)cleanup_log("resume_preflight_mail",preflight_mail);(void)cleanup_log("resume_preflight_samples",preflight_samples);
 (void)cleanup_log("resume_native_stage",vn_resume_detail(0));(void)cleanup_log("resume_native_read",vn_resume_detail(1));(void)cleanup_log("resume_native_reason",vn_resume_detail(2));(void)cleanup_log("resume_native_flags",vn_resume_detail(3));
 (void)cleanup_log("resume_link_result",resume_link_result);(void)cleanup_log("resume_repair_lease",get(&repair_word));(void)cleanup_log("resume_commit_state",get(&commit_state));
 (void)cleanup_log("retained_repair_event",w);(void)cleanup_log("retained_repair_result",get(&repair_result));(void)cleanup_log("retained_repair_network_verified",result);
 set(&commit_state,RC_FAILED);return 0;
}
