#include "entry.h"
#include "flag_contract.h"
#include "dynamic_alias.h"
#include "offline_flow.h"
#include "rebase_gate.h"
extern int da_retire_sample(DAVita *,Detail *);
extern int da_retire_commit(DAVita *,const RebaseGate *);
#include "user.h"
#include <psp2/kernel/modulemgr.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/net/net_syscalls.h>
#include <errno.h>
#include "../resident-resume/pause_heartbeat.h"
extern int vt41Bind(void *,uint32_t),vt41Exchange(void *,uint32_t),vt41Close(void);
static void (*observe)(unsigned);
static void note(unsigned v){if(observe)observe(v);}
static OfflineFlow recovery_flow;static RebaseGate rebase;static int recovery_started;
static DAVita alias,previous_alias;static unsigned resume_pending;static UPump pump;static NPPlan request_plan;static NUPlan next_plan;static NURelays request_relays;static uint32_t beats;static unsigned started,stopping,closed,failed,pump_init,draining,drain_acked;
static int fd=-1;static uint8_t scratch[1024] __attribute__((aligned(4)));static void *carrier;static DESend send_wire;static DERecv recv_wire;
static uint64_t now(void){return (uint64_t)sceKernelGetSystemTimeWide()/1000u;}
static uint64_t owner_id(void){return request_plan.owner;}
extern int vtWakeGate(void);
static int session_event=-1;
static int owner(void *v,uint64_t id,int quiet){if(vtWakeGate()<0)return 0;(void)v;if(id!=owner_id()||closed)return 0;if(!started)return !stopping&&quiet;int p=vtDynamicPhase();if(stopping)return quiet&&p==DC_QUIET;return quiet?(p==DC_ATTACHED||p==DC_LINKED):p==DC_ACTIVE;}
static int stop(void){if(!started)return EINVAL;if(drain_acked)return 0;stopping=1;return vtDynamicAdvance(DC_STOP);}
static int error(int rc){failed=1;if(started&&!stopping)(void)stop();return rc?rc:EIO;}
/* Numeric classes only, no arbitrary kernel/user buffers in logs. */
static int fail_tick(unsigned stage,int rc){error(rc);return -(int)stage;}
static int start(const uint8_t *b,uint32_t n){int event=vtWakeGate();if(event<0)return EAGAIN;
 if(!nu_decode(b,n,&next_plan))return EINVAL;
 if(!started&&failed&&fd==-1){failed=0;memset(&alias,0,sizeof alias);}
 if(started){
  if(!stopping||!closed||fd!=-1||carrier||send_wire||recv_wire||
     alias.phase!=DA_IDLE||vtDynamicPhase()!=DC_RESTORED||vtDynamicResult())return EBUSY;
  previous_alias=alias;memset(&alias,0,sizeof alias);memset(&pump,0,sizeof pump);
  memset(&request_plan,0,sizeof request_plan);beats=0;started=stopping=closed=pump_init=draining=drain_acked=failed=0;resume_pending=1;
 }
 if(stopping)return EINVAL;
 recovery_started=0;
 request_plan=next_plan.network;request_relays=next_plan.relays;HRVita pre={.spec={request_plan.own,request_plan.peers[0].ip,0,0,owner_id()},.control=request_plan.control,.relay=request_plan.relay};Detail base={0};
 if(!pre.spec.owner||!dr_tail(pre.spec.own)||!dr_tail(pre.spec.peer)||pre.spec.own==pre.spec.peer||vt_host_route_capture(&pre,&base))return error(EACCES);
 fd=sceNetSyscallSocket("vtd_alias",SCE_NET_AF_INET,SCE_NET_SOCK_DGRAM,0);if(fd<0)return error(EIO);
 int rc=resume_pending?da_recapture(&alias,&previous_alias,&pre.spec,pre.control,pre.relay,&base,fd,previous_alias.route.spec.virt,owner,NULL):da_capture(&alias,&pre.spec,pre.control,pre.relay,&base,fd,owner,NULL);if(!rc)rc=da_prepare_network_routes(&alias,&request_plan,&request_relays);if(!rc)rc=vtDynamicStart(b,n);
 if(rc){sceNetSyscallClose(fd);fd=-1;return error(rc);}started=1;session_event=event;resume_pending=0;return 0;
}
static int service(void){int rc=vtDynamicService(scratch,sizeof scratch);return rc==EAGAIN||rc==EBUSY?0:rc;}
/* Positive value is phase+1, negative value failure. Rust checks current
 * plan immediately before each tick and stops on invalidation. */
static int tick(void){
 if(!started||stopping||failed)return -1;
 int g=vtWakeGate();if(ph_changed(g,session_event))return PH_TICK_PAUSED;
 if(g<0||beats==UINT32_MAX)return fail_tick(2,ESTALE);
 int hb=vtDynamicHeartbeat(beats+1u);
 if(!hb)beats++;
 int result=ph_result(g,vtWakeGate(),session_event,hb);
 if(result==PH_PAUSE)return PH_TICK_PAUSED;
 if(result!=PH_OK)return fail_tick(2,ESTALE);
 int svc=service();if(ph_changed(vtWakeGate(),session_event))return PH_TICK_PAUSED;
 if(svc)return fail_tick(3,EIO);
 int p=vtDynamicPhase();int rc=0;
 if(p==DC_ATTACHED&&alias.phase==DA_CAPTURED){rc=da_set_address(&alias);if(rc)return fail_tick(4,rc);rc=vtDynamicAdvance(DC_LINK);}
 else if(p==DC_LINKED&&alias.phase==DA_ADDRESS){rc=da_set_route(&alias);if(rc)return fail_tick(5,rc);rc=vtDynamicAdvance(DC_ARM);}
 else if(p==DC_ACTIVE){if(alias.phase!=DA_LIVE)rc=EIO;}
 else if(p==DC_FROZEN&&draining){if(alias.phase!=DA_LIVE)rc=EIO;}
 else if(p<DC_WAIT||p>=DC_QUIET)rc=EIO;
 if(rc){return fail_tick(6,rc);}
 return p+1;
}
static int map_rc(int rc){return rc==0?U_OK:rc==EBUSY?U_BUSY:rc==EAGAIN?U_WAIT:U_ERR;}
static int bind_cb(void *v,UBind *b){(void)v;return map_rc(vt41Bind(b,sizeof *b));}
static int exchange_cb(void *v,URecord *r){(void)v;return map_rc(vt41Exchange(r,sizeof *r));}
static int close_cb(void *v){(void)v;return vtDynamicPhase()==DC_QUIET?U_OK:map_rc(vt41Close());}
static int stopped(void *v){(void)v;int p=vtDynamicPhase();return failed||stopping||(p!=DC_ACTIVE&&!(draining&&p==DC_FROZEN));}
static int send_cb(void *v,unsigned i,const uint8_t *p,size_t n){(void)v;return !stopped(NULL)&&i<request_plan.count&&send_wire?send_wire(carrier,i,p,n):U_ERR;}
static int recv_cb(void *v,unsigned i,uint8_t *p,size_t n,size_t *z){(void)v;return !stopped(NULL)&&i<request_plan.count&&recv_wire?recv_wire(carrier,i,p,n,z):U_ERR;}
static int bind(void *v,DESend s,DERecv r,uint64_t *epoch){if(!epoch||!s||!r||!v||stopped(NULL))return U_ERR;*epoch=0;
 if(!pump_init){uint8_t keys[U_PEERS][32]={{0}};for(unsigned i=0;i<request_plan.count;i++)memcpy(keys[i],request_plan.peers[i].key,32);carrier=v;send_wire=s;recv_wire=r;UBackend b={NULL,bind_cb,exchange_cb,close_cb,stopped,recv_cb,send_cb};if(u_init_count(&pump,&b,request_plan.nonce,keys,request_plan.count,now()))return U_ERR;pump_init=1;}
 if(carrier!=v||send_wire!=s||recv_wire!=r)return U_ERR;
 int rc=u_bind(&pump,now());if(rc==U_OK){if(pump.owner!=owner_id()){error(EIO);return U_ERR;}*epoch=pump.epoch;}else if(rc!=U_BUSY)error(EIO);return rc;
}
static int step(void){
 if(ph_changed(vtWakeGate(),session_event))return PH_TICK_PAUSED;
 if(!pump_init||stopped(NULL))return U_ERR;
 if(vtDynamicPhase()==DC_FROZEN)return 0;
 int rc=u_step(&pump,now());
 /* The pump can be faulted if a syscall crossed sleep. Shadow probe
  * may inspect surviving transports; it will NEVER commit that pump. */
 if(ph_changed(vtWakeGate(),session_event))return PH_TICK_PAUSED;
 if(rc)error(EIO);
 return rc;
}
static int drain(unsigned op){
 if(!started||!pump_init||stopping||failed)return EINVAL;
 if(op==1&&!draining&&vtDynamicPhase()==DC_ACTIVE){int rc=vtDynamicAdvance(DC_DRAIN);if(!rc)draining=1;return rc;}
 if(op==2&&draining&&vtDynamicPhase()==DC_FROZEN&&u_idle(&pump)){int rc=vtDynamicAdvance(DC_DRAIN_ACK);if(!rc)stopping=drain_acked=1;return rc;}
 return EBUSY;
}
/* Call only after stopping relay IO. No automatic unload or blind cleanup.
 * 0 pending, 1 verified restored, 2 restored with worker error, negative failure. */
static int finish(void){if(vtWakeGate()<0)return 0;
 if(!started||!stopping)return -1;
 note(801);int p=vtDynamicPhase();note(0x8100u|((unsigned)p&255u));if(p==DC_FAILED||p<0)return -10;
 note(802);if(service())return -11;note(803);
 if(p==DC_QUIET&&!closed){
  /* While offline retain the stopped owner and alias metadata. Never
   * pump carrier data or try route writes without a connected underlay.
   * Core's independently chosen deadline remains authoritative. */
  if(!recovery_started){of_begin(&recovery_flow,now());memset(&rebase,0,sizeof rebase);recovery_started=1;}
  note(804);int net=-1,nr=sceNetCtlInetGetState(&net);note(nr<0?0x8200u:0x8300u|((unsigned)net&255u));
  unsigned state=nr<0?OF_NET_UNKNOWN:net==3?OF_NET_UP:net>=0&&net<=2?OF_NET_DOWN:OF_NET_UNKNOWN;
  Detail d={0};unsigned probe=OF_PROBE_UNKNOWN;
  note(805);if(state==OF_NET_UP&&da_retire_sample(&alias,&d))probe=rebase_observe(&rebase,&recovery_flow,&d,alias.route.spec.wifi,alias.route.spec.virt);
  else rebase.valid=0;
  note(806);unsigned decision=of_observe(&recovery_flow,now(),owner(NULL,owner_id(),1),state,probe,0);
  if(decision==OF_PENDING){note(807);sceKernelDelayThread(500000);return 0;}
  note(808);if(decision!=OF_READY||!da_retire_commit(&alias,&rebase))return -15;
  note(809);if(pump_init&&u_close(&pump)!=U_OK){return -12;}
  carrier=NULL;send_wire=NULL;recv_wire=NULL;note(810);int remove_rc=da_remove(&alias);if(remove_rc||(alias.phase!=DA_IDLE&&alias.phase!=DA_CLOSED)){int stage=alias.cleanup_stage;if(fd>=0&&sceNetSyscallClose(fd)==0)fd=-1;return -(100+stage);}note(811);if(sceNetSyscallClose(fd))return -13;fd=-1;closed=1;unsigned cmd=alias.phase==DA_IDLE?rf_encode(DC_RESTORE,alias.idle_flags):DC_RESTORE;note(812);if(!cmd||vtDynamicAdvance(cmd)||!of_mutation_done(&recovery_flow,1))return -14;}
 note(813);if(p==DC_RESTORED)return closed?(of_verified(&recovery_flow,vtDynamicResult()==0)?1:2):-1;
 return 0;
}
#include "../resident-resume/retain_repair.h"
extern int vtResumeProbeIo(uint32_t),vtResumeProbeDone(uint32_t,unsigned,unsigned);
extern unsigned da_resume_retained(DAVita *,uint32_t,int (*)(uint32_t));
static int authorized(uint32_t w){return vtResumeProbeIo(w)==0;}
static int resume(uint32_t w){
 unsigned rc=RP_FAILED;
 if(authorized(w)&&started&&!stopping&&!failed&&pump_init&&pump.state==2){
  /* Fresh control socket, not the pre-suspend socket. This helper is
   * the sole owner; the transport pump remains paused. */
  int fresh=sceNetSyscallSocket("vtd_resume_alias",SCE_NET_AF_INET,SCE_NET_SOCK_DGRAM,0);
  if(fresh<0||!authorized(w)){if(fresh>=0&&authorized(w))sceNetSyscallClose(fresh);goto resume_done;}
  if(!authorized(w))goto resume_done;
  if(fd>=0&&fd!=fresh&&sceNetSyscallClose(fd)){if(authorized(w))sceNetSyscallClose(fresh);goto resume_done;}
  if(!authorized(w))goto resume_done;
  fd=alias.fd=fresh;
  for(unsigned i=0;i<140&&authorized(w);i++){
   rc=da_resume_retained(&alias,(uint32_t)w,authorized);if(rc!=RP_WAIT)break;
   sceKernelDelayThread(50000);
  }
 }
resume_done:
 (void)vtResumeProbeDone(w,rc,0);
 return (int)rc;
}
#include "../resident-resume/resume_commit.h"
#include "../resident-resume/channel_resume.h"
extern int vtResumeChannel(uint32_t,unsigned,void *,uint32_t);
extern int u_resume_sync(UPump *,const ChannelResume *,uint32_t,uint64_t);
static int sync_channel(uint32_t w){
 ChannelResume r={0};int rc=vtResumeChannel(w,RC_TAKE,&r,sizeof r);
 if(rc)return rc==EAGAIN?1:-1;
 if(!started||stopping||failed||!pump_init||u_resume_sync(&pump,&r,w,now())){(void)vtResumeChannel(w,RC_ABORT,NULL,0);return -1;}
 session_event=(int)w;return 0;
}
int module_start(SceSize n,const void *p){DE *e=NULL;if(n!=sizeof e||!p)return -1;memcpy(&e,p,sizeof e);if(!e||e->abi!=DE_ABI||e->size!=sizeof *e||e->start||e->tick||e->bind||e->step||e->stop||e->finish||e->drain||!e->observe||e->resume||e->sync)return -1;observe=e->observe;e->start=start;e->tick=tick;e->bind=bind;e->step=step;e->stop=stop;e->finish=finish;e->drain=drain;e->resume=resume;e->sync=sync_channel;return SCE_KERNEL_START_SUCCESS;}
int module_stop(SceSize n,const void *p){(void)n;(void)p;return SCE_KERNEL_STOP_CANCEL;}
