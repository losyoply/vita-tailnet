"""4b410: connect the retained channel, replacement transport and wake gate.
No device deployment. All operations use the existing owner and worker.
"""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b40f';p=r/'4b410';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
f=p/'kernel_probe.inc'
edit(f,'static void resume_to_offline(uint32_t old){','''#include "../resident-resume/resume_commit.h"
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
static int resume_to_offline(uint32_t old){''')
edit(f,'sleep_retire_wait();uint32_t w=vt_sleep_event();unsigned settled=SM_READY;int result=0;','sleep_retire_wait();uint32_t w=vt_sleep_event();unsigned settled=SM_READY;int result=0;set(&commit_state,RC_IDLE);set(&commit_event,w);')
edit(f,'if(rl_load(&repair_word)==rl_word(w,RL_VERIFIED))result=native_observation(w,1);','''if(rl_load(&repair_word)==rl_word(w,RL_VERIFIED))result=native_observation(w,1);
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
 set(&commit_state,RC_COMMITTED);publish_status(BS_CONNECTED);return 1;''')
edit(f,' /* The next stage must reconnect authenticated transports and reconcile\n  * channel sequences before commit. Do not deploy this intermediate build. */',' set(&commit_state,RC_FAILED);return 0;')
# Only allow the worker's successful transaction to skip retirement.
edit(g/'kernel.c',' Drain42 drain={0};unsigned draining=0,announced=0,cancelled=0;',' Drain42 drain={0};unsigned draining=0,announced=0,cancelled=0;\nresume_active:')
edit(g/'kernel.c','if(announced&&!draining&&!get(&ui_stop_epoch)&&get(&command)==DC_ARM)resume_to_offline(initial_event);','''if(announced&&!draining&&!get(&ui_stop_epoch)&&get(&command)==DC_ARM&&resume_to_offline(initial_event)){
   initial_event=vt_sleep_event();sleep_event=sleep_seen=sleep_cancel_word=0;rc=0;goto resume_active;
  }''')
# Distinguish interruption from a live failure. Do not call destructive
# stop while sleep admission is closed. An already damaged native/crypto
# object must still fail the independently checked resume transaction.
edit(g/'worker.c','static int scope(void *ctx,uint64_t owner){','extern int vt_sleep_live(void);\nstatic int scope(void *ctx,uint64_t owner){')
edit(g/'worker.c','if(!proof(proof_ctx,owner,&idx)){scope_fault=2;return 0;}','if(!proof(proof_ctx,owner,&idx)){if(vt_sleep_live())scope_fault=2;return 0;}')
edit(g/'worker.c','int rc=vn_step();if(rc&&rc!=EAGAIN&&rc!=EBUSY)(void)dw_stop();return rc;','int rc=vn_step();if(!vt_sleep_live())return EAGAIN;if(rc&&rc!=EAGAIN&&rc!=EBUSY)(void)dw_stop();return rc;')
edit(g/'native.c','if(why&&!native_guard_fault)native_guard_fault=why;','if(!vt_sleep_live())return 0;\n if(why&&!native_guard_fault)native_guard_fault=why;')
edit(g/'native.c','int rc=vl_step();if(rc==EBUSY||rc==EAGAIN)return rc;if(!rc)rc=me_step(&edge,time64());if(rc){(void)vn_stop();return rc;}return 0;','int rc=vl_step();if(!vt_sleep_live())return EAGAIN;if(rc==EBUSY||rc==EAGAIN)return rc;if(!rc)rc=me_step(&edge,time64());if(!vt_sleep_live())return EAGAIN;if(rc){(void)vn_stop();return rc;}return 0;')
# Refresh the worker route clock only from the just-verified kernel route
# observation. Never clear an unrelated native guard/ownership failure.
with (g/'worker.c').open('a') as f:f.write('''
int dw_resume_scope(unsigned index,uint64_t sampled){
 uint64_t n=now();if(!self()||state!=4||core.state!=NO_ENABLED||vpin_check(pid)||!route.count||index!=route.pending[0].ifindex||!sampled||sampled>n||n-sampled>10000u||scope_fault)return 0;
 at=sampled;fresh_valid=1;return 1;
}
''')
with (g/'native.c').open('a') as f:f.write('''
/* Called solely on the paused native worker after two independently
 * matching native/Shell samples. Discard pre-wake edge/firmware TX,
 * retain descriptor and crypto epoch. No new native ownership. */
static int resume_discard_live(void *v){uint32_t w=*(uint32_t *)v;return own_thread()&&state==5&&vt_sleep_inspect()&&!vt_sleep_live()&&vt_sleep_event()==w&&native_owned()&&!native_uncertain&&!vl_stopped();}
int vn_resume_payload(uint32_t w,unsigned index){
 if(!own_thread()||state!=5||!index||index!=driver_epoch.index||driver_epoch.state!=RE_LIVE||!vt_sleep_inspect()||vt_sleep_live()||vt_sleep_event()!=w||native_uncertain||if_observation_fault||native_guard_fault||!edge.active||edge.fault||edge.closing||!resident_owned())return 0;
 uint32_t stops=__atomic_load_n(&events[1],__ATOMIC_ACQUIRE);
 if(stops<driver_epoch.stop_base)return 0;
 /* A firmware stop notification across a confirmed wake is not a
  * descriptor destruction. The worker just proved exact flags/index. */
 driver_epoch.stop_base=stops;
 if(!resume_discard_live(&w))return 0;
 for(unsigned i=0;i<edge.count;i++){if(edge.peer[i].count>ME_DEPTH)return 0;edge.cancelled+=edge.peer[i].count;epoch_wipe(edge.peer[i].queue,sizeof edge.peer[i].queue);edge.peer[i].head=edge.peer[i].count=0;}
 epoch_wipe(edge.frame,sizeof edge.frame);epoch_wipe(edge.ip,sizeof edge.ip);edge.last=time64();
 RBFlushOps ops={&w,resume_discard_live,ft_kicks,ft_dequeue};unsigned dropped=0;
 if(rb_flush(&ops,&dropped)||!resume_discard_live(&w))return 0;
 tw_start(&txwake,kick_count());return resume_discard_live(&w);
}
''')
# Helper ABI v3c: explicit sync callback; only updates session_event after
# copying the kernel's authoritative sequence record into its existing pump.
edit(p/'entry.h','DE_ABI=0x5654443b','DE_ABI=0x5654443c')
edit(p/'entry.h','int (*resume)(uint32_t);','int (*resume)(uint32_t);int (*sync)(uint32_t);')
edit(p/'helper.c','int module_start(SceSize n,const void *p){','''#include "../resident-resume/resume_commit.h"
extern int vtResumeChannel(uint32_t,unsigned,void *,uint32_t);
extern int u_resume_sync(UPump *,const ChannelResume *,uint32_t,uint64_t);
static int sync_channel(uint32_t w){
 ChannelResume r={0};int rc=vtResumeChannel(w,RC_TAKE,&r,sizeof r);
 if(rc)return rc==EAGAIN?1:-1;
 if(!started||stopping||failed||!pump_init||u_resume_sync(&pump,&r,w,now())){(void)vtResumeChannel(w,RC_ABORT,NULL,0);return -1;}
 session_event=(int)w;return 0;
}
int module_start(SceSize n,const void *p){''')
# The helper uses a pre-existing user.h include path; explicitly import ABI.
edit(p/'helper.c','#include "../resident-resume/resume_commit.h"','#include "../resident-resume/resume_commit.h"\n#include "../resident-resume/channel_resume.h"')
edit(p/'helper.c','||e->resume)return -1;','||e->resume||e->sync)return -1;')
edit(p/'helper.c','e->resume=resume;return','e->resume=resume;e->sync=sync_channel;return')
edit(p/'entry.c','int r=probe_session_wake;probe_session_wake=-1;if(r<0)return 0;','int r=probe_session_wake;if(r<0)return 0;')
edit(p/'entry.c','int vt_session_probe_event(void){return probe_session_wake;}','''int vt_session_probe_event(void){return probe_session_wake;}
#include "../resident-resume/resume_commit.h"
extern int vtResumeChannel(uint32_t,unsigned,void *,uint32_t);
int vt_session_transport_live(uint32_t w){return vtWakeGate()==(int)w&&!vtResumeChannel(w,RC_CHECK,NULL,0);}
int vt_session_transport_begin(uint32_t w){
 if(!vt_session_transport_live(w))return 0;
 if(sock>=0){close(sock);sock=-1;}
 return vt_io_generation((int)w)&&vt_session_transport_live(w);
}
int vt_session_transport_abort(uint32_t w){return vtResumeChannel(w,RC_ABORT,NULL,0);}
int vt_session_transport_commit(uint32_t w){
 if(!vt_session_transport_live(w)||vtResumeChannel(w,RC_ACCEPT,resume_scratch,sizeof resume_scratch))return 0;
 for(unsigned i=0;i<150&&vtWakeGate()==(int)w;i++){
  int rc=vtResumeChannel(w,RC_STATUS,NULL,0);
  if(!rc){session_wake=(int)w;probe_session_wake=-1;session_power=vt_resume_generation();sock=socket(AF_INET,SOCK_DGRAM,0);return 1;}
  if(rc!=EAGAIN)break;
  sceKernelDelayThread(100000);
 }return 0;
}''')
edit(p/'entry.c','stage==102||stage==111','stage==102||stage==111||(stage>=126&&stage<=132)')
edit(p/'kernel.yml','        - vtResumeProbeDone','        - vtResumeProbeDone\n        - vtResumeChannel')
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b40f','4b410'))
edit(p/'link-arm.sh','-nostdlib -nostartfiles -Wl,-q -Wl,-e,module_start','-nostdlib -nostartfiles -Wl,-q -Wl,--defsym=__sce_headroom=0x1000 -Wl,-e,module_start')
print('RETAINED_RESUME_COMMIT_GENERATED')
