/* Only included in the independently loaded diagnostic kernel. One
 * main-thread owner, one bounded slot per direction, one worker. */
#include "pilot70-wire.h"
#include "../../release-service/data-plane.h"
#include <psp2kern/kernel/sysmem.h>
#include <errno.h>
static unsigned p69_lock,p69_open,p69_state,p69_out,p69_in,p69_sent,p69_received;
#include "../../release-service/mailbox-fair.h"
static MailboxFair p77_fair;
static unsigned p77_lock_busy,p77_phase_busy,p77_yields,p77_ack_busy;
static SceUID p69_pid;
static unsigned p70_session,p81_retired;
#include "../../release-service/managed86-lease.h"
static M86Lease p86_lease;
#include "../../release-service/initial-shell-bind.h"
#include "../../release-service/managed91-policy.h"
static uint32_t p90_previous,p90_target,p90_owner;
static unsigned p90_wake_stage;
static int p90_shell,p90_bind_shell;

static P69Message p69_plan;
static ReleasePlane p71_plane;
#include "../../release-service/multi78-wire.h"
static Multi78Plan m78_plan;
static unsigned m78_sent[ME_N],m78_received[ME_N];
static int m78_ready(void){return p71_plane.active&&p71_plane.channel.active&&p71_plane.edge.active&&m78_plan.plan.network.count>0;}
static uint8_t p71_scratch[TF_MTU];
#include "../../service-lifecycle/native-owner-event.h"
#include "../../service-lifecycle/route-record.h"
static VtRouteRecord sl_routes;
#include "../../service-lifecycle/native-route-read.h"
static int sl_live_guard(void *v,const VtRouteIntent *i){
 SlReadContext *c=v;
 return c&&i&&c->pid==(SceUID)i->pid&&i->pid==p90_owner&&i->session==p70_session&&i->shell==(unsigned)p90_shell&&sl_owner_bound&&!sl_dead()&&np_kernel_io()&&np_epoch==c->epoch&&!p81_unsafe;
}

static int p69_enter(void){unsigned zero=0;return __atomic_compare_exchange_n(&p69_lock,&zero,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED);}
static void p69_leave(void){__atomic_store_n(&p69_lock,0,__ATOMIC_RELEASE);}
#include "../../service-lifecycle/native-recovery.h"
static RSTicket p71_ticket(void){return (RSTicket){p69_plan.session,{p69_plan.epoch,(int32_t)p69_plan.shell,p69_plan.session,1}};}
static RSNetwork p71_network(void){RSNetwork n=p71_ticket().network;n.native=np_kernel_event();n.ready=np_kernel_io()&&p69_open&&p69_state==2;return n;}
static uint64_t p71_now(void){return ksceKernelGetSystemTimeWide()*1000ull;}

int vtPilot69(void *u,unsigned bytes){
 int s,rc=EACCES;ENTER_SYSCALL(s);SceUID pid=ksceKernelGetProcessId();char title[32]={0};
 if(!u||bytes!=sizeof(P69Message)||pid<=0||ksceKernelGetThreadId()!=ksceKernelGetProcessMainThread(pid)||ksceKernelSysrootGetProcessTitleId(pid,title,sizeof title)<0)goto done;
 int manager=!memcmp(title,"VTBG00003",10);if(!manager&&memcmp(title,"VTBG00004",10))goto done;
 if(!p69_enter()){__atomic_add_fetch(&p77_lock_busy,1,__ATOMIC_RELAXED);mf_collision(&p77_fair);rc=EAGAIN;goto done;}mf_acquired(&p77_fair);
 static P69Message m;memset(&m,0,sizeof m);if(ksceKernelMemcpyUserToKernel(&m,u,sizeof m)){rc=EFAULT;goto unlock;}
 if(manager){rc=m.op>=P97_RECOVER_ROUTES&&m.op<=P97_VERIFY_PARKED?sl_recover_routes(u,pid,&m):EACCES;goto unlock;}
 if(m.op==P97_CLAIM_RETAINED||m.op==P97_QUERY_RETAINED){rc=sl_claim_retained(u,pid,&m);goto unlock;}
 if(sl_dead()){rc=ESTALE;goto unlock;}
 if(m.op==P97_MARK_PARKED){
  rc=ESTALE;unsigned wifi=m.peer>>16,virt=m.peer&65535u;
  if(m.len||m.own||!p69_open||p69_state||!np_kernel_io()||pid!=(SceUID)p90_owner||m.epoch!=np_epoch||m.session!=p70_session||m.shell!=(unsigned)p90_shell||p81_unsafe||p71_plane.active||p71_plane.channel.active||p71_plane.edge.active||p69_out||p69_in||!sl_owner_bound)goto unlock;
  if(sl_routes.phase!=VRR_EMPTY&&(sl_routes.phase!=VRR_PARKED||sl_routes.intent.pid!=(unsigned)pid||sl_routes.intent.wifi!=wifi||sl_routes.intent.virt!=virt))goto unlock;
  if(sl_routes.phase==VRR_PARKED&&vrr_matches(&sl_routes,pid,m.session,m.epoch,m.shell)){rc=0;goto unlock;}
  SlReadContext c={.scratch=u,.pid=pid,.epoch=np_epoch};
  if(sl_park_network(&c,wifi,virt)&&!sl_dead())rc=vrr_parked_record(&sl_routes,pid,m.session,m.epoch,m.shell,wifi,virt)?0:ESTALE;
  goto unlock;
 }
 if(m.op==P96_ROUTE_BEGIN){
  if(sl_routes.phase!=VRR_PARKED||!vrr_matches(&sl_routes,pid,m.session,m.epoch,m.shell)||sl_routes.intent.wifi!=(m.peer>>16)||sl_routes.intent.virt!=(m.peer&65535u)||!p69_open||p69_state||!np_kernel_io()||pid!=(SceUID)p90_owner||m.epoch!=np_epoch||m.session!=p70_session||m.shell!=(unsigned)p90_shell||!m.len||m.len>sizeof m.ip||!m78_decode(&m78_plan,m.ip,m.len)||m.own!=m78_plan.plan.network.own||memcmp(m.nonce,m78_plan.plan.network.nonce,16)){rc=ESTALE;goto unlock;}
  VtRouteIntent i={.pid=(uint32_t)pid,.session=m.session,.native=m.epoch,.shell=m.shell,.own=m.own,.wifi=m.peer>>16,.virt=m.peer&65535u,.count=m78_plan.plan.network.count,.control=m78_plan.plan.network.control,.relays=m78_plan.plan.relays};
  for(unsigned n=0;n<i.count;n++)i.peers[n]=m78_plan.plan.network.peers[n].ip;
  SlReadContext c={.scratch=u,.pid=pid,.epoch=np_epoch};VtRouteOps o={.ctx=&c,.guard=sl_live_guard,.read=sl_route_read};
  if(!sl_park_network(&c,i.wifi,i.virt)){rc=ESTALE;goto unlock;}
  memset(&sl_routes,0,sizeof sl_routes);
  if(vrr_capture(&sl_routes,&i,&o))rc=0;
  else{(void)vrr_parked_record(&sl_routes,pid,m.session,m.epoch,m.shell,i.wifi,i.virt);rc=ESTALE;}
  goto unlock;
 }
 if(m.op==P96_ROUTE_COMMIT||m.op==P96_ROUTE_CLEAR){
  if(pid!=(SceUID)p90_owner||!vrr_matches(&sl_routes,pid,m.session,m.epoch,m.shell)){rc=ESTALE;goto unlock;}
  SlReadContext c={.scratch=u,.pid=pid,.epoch=np_epoch};VtRouteOps o={.ctx=&c,.guard=sl_live_guard,.read=sl_route_read};
  if(m.op==P96_ROUTE_COMMIT){if(!p69_open||p69_state||!np_kernel_io()||m.epoch!=np_epoch||m.session!=p70_session||m.len){rc=ESTALE;goto unlock;}rc=vrr_observe_installed(&sl_routes,&o)?0:ESTALE;goto unlock;}
  int quiet=!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in&&!p81_unsafe;
  int same=p69_state==5&&p69_open&&np_kernel_io()&&m.epoch==np_epoch;
  int wake=p81_retired&&!p69_open&&__atomic_load_n(&p90_wake_stage,__ATOMIC_ACQUIRE)==2&&m.epoch==p90_previous&&m.session==p70_session&&np_real_wake(m.epoch,np_kernel_event());
  unsigned wifi=sl_routes.intent.wifi,virt=sl_routes.intent.virt;
  rc=ESTALE;
  if(quiet&&(same||wake)&&sl_park_network(&c,wifi,virt)&&vrr_clear_live(&sl_routes,&o))
   rc=vrr_parked_record(&sl_routes,pid,m.session,m.epoch,m.shell,wifi,virt)?0:EIO;
  goto unlock;
 }
 if(m.op==P90_WAKE_STATE){
  unsigned stage=__atomic_load_n(&p90_wake_stage,__ATOMIC_ACQUIRE);
  if(!stage||!p81_retired||p81_unsafe||p69_open||p71_plane.active||p71_plane.channel.active||p71_plane.edge.active||p69_out||p69_in||pid!=(SceUID)p90_owner||m.session!=p70_session||m.epoch!=p90_previous||m.shell!=(unsigned)p90_shell||np_kernel_event()!=p90_target||!np_real_wake(m.epoch,p90_target)){rc=ESTALE;goto unlock;}
  m.len=stage;rc=ksceKernelMemcpyKernelToUser(u,&m,sizeof m)?EFAULT:0;goto unlock;}
 if(m.op==P86_HEARTBEAT){
  if(!p69_open||!np_kernel_io()||m.epoch!=np_epoch||m.session!=p70_session||p81_unsafe||(p90_owner&&p90_owner!=(uint32_t)pid)||!initial_shell_match(p90_bind_shell,p90_shell,(int)m.shell)||!m86_touch(&p86_lease,(uint32_t)pid,m.session,ksceKernelGetSystemTimeWide())){rc=ESTALE;goto unlock;}
  if(!sl_bind((unsigned)pid)){rc=ESTALE;goto unlock;}p90_owner=(uint32_t)pid;p90_shell=(int)m.shell;p90_bind_shell=0;rc=0;goto unlock;}
 if(m.op==P86_REARM){
  unsigned proof=p69_open&&np_kernel_io()&&m.epoch==np_epoch&&m.shell==(unsigned)p90_shell&&!p90_bind_shell&&pid==p69_pid&&p69_same(&m,&p69_plan)&&p69_state==5&&!p81_unsafe&&!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in;
  if(!m86_next(&p86_lease,(uint32_t)pid,m.session,ksceKernelGetSystemTimeWide(),proof)){rc=ESTALE;goto unlock;}
  p70_session=p86_lease.serial;if(sl_routes.phase==VRR_PARKED)sl_routes.intent.session=p70_session;p69_state=0;memset(&p69_plan,0,sizeof p69_plan);rc=0;goto unlock;}
 if(m.op==P81_RETIRED){
  if(pid!=p69_pid||!p69_same(&m,&p69_plan)||p70_session>=W82_TEST_SESSIONS||p69_open||p71_plane.active||!p81_retired||p81_unsafe||!np_real_wake(m.epoch,np_kernel_event())){rc=ESTALE;goto unlock;}
  m.len=1;rc=ksceKernelMemcpyKernelToUser(u,&m,sizeof m)?EFAULT:0;goto unlock;}
 if((!p69_open&&m.op!=P69_STATUS)||m.epoch!=np_kernel_event()||!np_kernel_io()){rc=ESTALE;goto unlock;}
 if(m.op==P69_START){if(!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())||sl_routes.phase!=VRR_INSTALLED||!vrr_matches(&sl_routes,pid,m.session,m.epoch,m.shell)||p69_state||m.peer||!m.len||m.len>sizeof m.ip||m.session!=p70_session||(p69_pid&&p69_pid!=pid)||(p90_bind_shell||m.shell!=(unsigned)p90_shell||m.session!=p86_lease.serial||p86_lease.pid!=(uint32_t)pid||p90_owner!=(uint32_t)pid)){rc=EINVAL;goto unlock;}if(!m78_decode(&m78_plan,m.ip,m.len)||m.own!=m78_plan.plan.network.own||memcmp(m.nonce,m78_plan.plan.network.nonce,16)){rc=EINVAL;goto unlock;}
  if(sl_routes.intent.own!=m.own||sl_routes.intent.count!=m78_plan.plan.network.count){rc=EINVAL;goto unlock;}
  for(unsigned n=0;n<sl_routes.intent.count;n++)if(sl_routes.intent.peers[n]!=m78_plan.plan.network.peers[n].ip){rc=EINVAL;goto unlock;}
  p69_pid=pid;p69_plan=m;p69_state=1;rc=0;goto unlock;}
 if(pid!=p69_pid||!p69_same(&m,&p69_plan)){rc=EACCES;goto unlock;}
 if(m.op==P69_STATUS){m.len=p69_state;rc=ksceKernelMemcpyKernelToUser(u,&m,sizeof m)?EFAULT:0;goto unlock;}
 if(m.op==P69_STOP){if(p69_state==1||p69_state==2)p69_state=3;rc=0;goto unlock;}
 if(p69_state!=2||!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())){p77_phase_busy++;if(m.op==P71_ACK)p77_ack_busy++;rc=p69_state>=3?ESTALE:EAGAIN;goto unlock;}
 unsigned lane=m.peer;if(!m78_lane(&m78_plan,lane,m.key)){rc=EACCES;goto unlock;}unsigned bit=1u<<lane;RSTicket t=p71_ticket();RSNetwork n=p71_network();
 if(m.op==P69_TAKE){if(p69_out&bit){rc=EBUSY;goto unlock;}size_t z=0;rc=pc_send(&p71_plane.channel,t,n,lane,m.key,p71_scratch,sizeof p71_scratch,&z,p71_now());if(rc){if(rc==EACCES)rc=EAGAIN;goto unlock;}
  if(!m78_packet(&m78_plan,lane,p71_scratch,z,0)){(void)pc_sent(&p71_plane.channel,t,n,lane,m.key,PC_DROP,p71_now());memset(p71_scratch,0,sizeof p71_scratch);rc=EAGAIN;goto unlock;}
  m.len=(uint32_t)z;memcpy(m.ip,p71_scratch,z);memset(p71_scratch,0,sizeof p71_scratch);
  if(ksceKernelMemcpyKernelToUser(u,&m,sizeof m)){(void)pc_sent(&p71_plane.channel,t,n,lane,m.key,PC_RETRY,p71_now());rc=EFAULT;goto unlock;}p69_out|=bit;rc=0;}
 else if(m.op==P71_ACK){if(!(p69_out&bit)){rc=EINVAL;goto unlock;}rc=pc_sent(&p71_plane.channel,t,n,lane,m.key,PC_SENT,p71_now());if(!rc){p69_out&=~bit;p69_sent++;m78_sent[lane]++;}}
 else if(m.op==P69_PUT){if(!m78_packet(&m78_plan,lane,m.ip,m.len,1)){rc=EACCES;goto unlock;}rc=pc_receive(&p71_plane.channel,t,n,lane,m.key,m.ip,m.len,p71_now());if(!rc){p69_received++;m78_received[lane]++;}}
 else rc=EINVAL;
unlock:memset(&m,0,sizeof m);p69_leave();
done:EXIT_SYSCALL(s);return rc;
}
typedef struct {QueryContext *q;uint32_t rx,ev,deq;} P69Native;
static RSNetwork p71_sample(void *v){P69Native *p=v;RSNetwork n=p71_network();if(!owned(p->q->cont,p->q->a,p->q->f,p->q->mac))n.ready=0;return n;}
static int p71_ready(void *v,RSTicket t){RSNetwork n=p71_sample(v);return n.ready&&t.serial==p69_plan.session&&n.native==t.network.native&&n.shell==t.network.shell&&n.link==t.network.link;}
static int p69_pull(void *v,RSTicket t,uint8_t *p,size_t cap,size_t *n){P69Native *x=v;unsigned z=0;*n=0;if(cap<FRAME_MAX||!p71_ready(v,t))return ESTALE;int rc=dequeue_local(x->q,x->deq,p,&z);if(rc>0){*n=z;return 0;}return rc<0?EIO:EAGAIN;}
static int p69_inject(void *v,RSTicket t,const uint8_t *p,size_t n){P69Native *x=v;if(!p71_ready(v,t)||!tf_capacity(n))return EIO;return inject_local(x->q,x->rx,x->ev,p,(unsigned)n)?0:EIO;}
static int pilot69_worker(QueryContext *q,uint32_t rx,uint32_t ev,uint32_t deq,unsigned session){
 if(!p69_enter())return 0;
 if(p69_open||!np_kernel_io()||(session==1?(p70_session||p69_state!=0||np_epoch!=0):(!m90_next_serial(p70_session,session)||!p81_retired||p81_unsafe||p71_plane.active||p71_plane.channel.active||p71_plane.edge.active||!np_real_wake(p90_previous,np_epoch)))){p69_leave();return 0;}
 sl_capture_driver(q,rx,ev,deq);
 p70_session=session;p90_bind_shell=session==1?SHELL_FIRST:SHELL_AFTER_WAKE;__atomic_store_n(&p90_wake_stage,0,__ATOMIC_RELEASE);p86_lease=(M86Lease){.serial=session,.pid=p90_owner,.last=ksceKernelGetSystemTimeWide()};p81_retired=0;p69_state=p69_out=p69_in=p69_sent=p69_received=0;p69_open=1;memset(&p69_plan,0,sizeof p69_plan);p69_leave();
 if(!record(q->fd,"pilot_worker_ready",session))return 0;
 int ok=0;memset(&p77_trace,0,sizeof p77_trace);P69Native p={q,rx,ev,deq};DPBackend b={&p,p71_sample,p69_pull,p69_inject};
 while(np_kernel_io()){
  if(marker_present(STOP_GATE,STOP_VALUE))break;
  if(mf_skip(&p77_fair)){p77_yields++;ksceKernelDelayThread(10000);continue;}
  if(p69_enter()){
   if(sl_dead()||!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())){
    if(p69_state==2){p69_state=3;record(q->fd,"owner_exit_retire",p70_session);}
    else if((p69_state==0||p69_state==1||p69_state==5)&&!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in&&!p81_unsafe){
     /* Before any data session exists, preserve state zero so a late
      * initial heartbeat can bind. An abandoned started session parks. */
     if(p69_state||sl_dead()){p69_state=5;p86_lease.retired=1;}
     p69_leave();ksceKernelDelayThread(100000);continue;
    }else if(p69_state!=3){p69_leave();break;}
   }
   if(p69_state==1){ok=0;memset(&p77_trace,0,sizeof p77_trace);memset(m78_sent,0,sizeof m78_sent);memset(m78_received,0,sizeof m78_received);p69_state=2;if(dp_open(&p71_plane,p71_ticket(),p69_plan.own,q->mac,m78_plan.peers,m78_plan.plan.network.count,&b,ksceKernelGetSystemTimeWide()/1000ull))p69_state=4;}
   if(p69_state==2){p77_compact_fd=q->fd;int rc=dp_step(&p71_plane,ksceKernelGetSystemTimeWide()/1000ull);p77_compact_fd=-1;if(rc||p77_trace.fault)p69_state=4;}
   if(p69_state==3||p69_state==4){ok=((p69_state==3&&m78_ready())||(p69_state==4&&!p71_plane.active))&&!p81_unsafe&&!p77_trace.fault&&!p71_plane.edge.fault&&owned(q->cont,q->a,q->f,q->mac);
    if(p71_plane.active&&dp_revoke(&p71_plane,p71_ticket()))ok=0;
    if(p71_plane.active||p71_plane.channel.active||p71_plane.edge.active)ok=0;memset(p71_scratch,0,sizeof p71_scratch);p69_out=p69_in=0;p69_state=ok?5:4;if(ok){p86_lease.retired=1;record(q->fd,"managed_retired_serial",p70_session);p69_leave();}else{p69_leave();break;}continue;}
   p69_leave();
  }
  ksceKernelDelayThread(10000);
 }
 int closed=0;for(unsigned i=0;i<100;i++){if(p69_enter()){p69_open=0;if(p69_state!=5)p69_state=4;if(p71_plane.active&&dp_revoke(&p71_plane,p71_ticket()))ok=0;memset(p71_scratch,0,sizeof p71_scratch);p69_out=p69_in=0;p69_leave();closed=1;break;}ksceKernelDelayThread(1000);}if(!closed)ok=0;else if(!p81_unsafe&&!np_kernel_io()&&p90_owner){if(p69_enter()){p81_retired=!p69_open&&!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in;p69_leave();}}
 if(!trace_flush(&p77_trace,p77_trace_write,&q->fd))ok=0;record(q->fd,"stream_mailbox_lock_busy",__atomic_load_n(&p77_lock_busy,__ATOMIC_RELAXED));record(q->fd,"stream_mailbox_phase_busy",p77_phase_busy);record(q->fd,"stream_mailbox_ack_phase_busy",p77_ack_busy);record(q->fd,"stream_mailbox_yields",p77_yields);
 record(q->fd,"stream_edge_fault",p71_plane.edge.fault);record(q->fd,"stream_reject_reason",p71_plane.edge.reject_reason);record(q->fd,"stream_reject_length",p71_plane.edge.reject_length);record(q->fd,"stream_rejected",(uint32_t)p71_plane.edge.rejected);record(q->fd,"stream_policy_drops",(uint32_t)p71_plane.edge.policy_drops);record(q->fd,"stream_offered",(uint32_t)p71_plane.edge.peer[0].offered);for(unsigned j=0;j<m78_plan.plan.network.count;j++){record(q->fd,"multi_lane_sent",(j+1)*256+m78_sent[j]);record(q->fd,"multi_lane_received",(j+1)*256+m78_received[j]);record(q->fd,"multi_lane_injected",(j+1)*256+(uint32_t)p71_plane.edge.peer[j].injected);}record(q->fd,"stream_sent",p69_sent);record(q->fd,"stream_received",p69_received);record(q->fd,"stream_injected",(uint32_t)p71_plane.edge.peer[0].injected);record(q->fd,"pilot_worker_pass",ok?session:0);return ok;
}
