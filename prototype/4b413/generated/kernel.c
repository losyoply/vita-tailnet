#include "../offline_retire.h"
#include "../rebase_gate.h"
#include "../expired_retire.h"
#include "../timeout_retire.h"
#include "../quiet_wait.h"
#include "../retire_mail.h"
#include "owner_title.h"
#include "same_owner.h"
#include "../4b3a1/route_recovery.h"
#include "../4b3a2/alias_recovery.h"
#include "../4b3a3/recovery_ui.h"
#include "../4b39f/handoff.h"
#include "status.h"
#include "../4b39d/command.h"
#include "../4b39b/recovery.h"
#include "plan.h"
#include "flag_contract.h"
#include "resident_reconnect.h"
#include "../4b368/proof.h"
#include "session.h"
#include "worker_join.h"
#include "epoch_gate.h"
#include "drain42.h"
#include <psp2/kernel/error.h>
#include "worker.h"
#include "../4b315/mail.h"
#include <psp2kern/kernel/cpu.h>
#include <psp2kern/kernel/processmgr.h>
#include <psp2kern/kernel/sysmem.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/io/fcntl.h>
#include <psp2kern/io/stat.h>
#include "reentry.h"
#include <psp2kern/netps.h>
extern int vpin_open_current(void),vpin_check(uint32_t),vpin_close(void),vl_bound(void),vl_retire(void);
extern void vn_admin_retire(void);
extern int vn_snapshot(V42Snapshot *,int *),vn_late_empty(void);
extern unsigned vn_resident_idle(unsigned,unsigned),vn_resident_fault(void),vn_resident_initial(void),vn_resident_uncertain(void);
extern unsigned vn_resident_diag(unsigned,unsigned),vn_resident_active(void),vn_final_tx(unsigned),vn_resident_boundary(void);
extern unsigned dw_scope_fault(void),dw_scope_refreshes(void),dw_scope_age_max(void),vn_guard_fault(void);
extern unsigned dw_scope_reason(void),dw_scope_wait(void),dw_scope_read_age(void);
extern int ksceKernelSysrootGetProcessTitleId(SceUID,char *,SceSize);
static Reconnect reconnect;static unsigned boundary_ok,discard_ok,timeout_retired,expired_retired;static VSession session;static WorkerJoin worker;static RetireGate service_gate;static unsigned final_phase,software_drained;static DCPlan p;static Detail base,installed[MP_PEERS];static RetireMail route_mail;
#define mail route_mail.live
static BRJournal recovery_journal;
static RRProgress recovery_progress;
static unsigned recovery_eligible,recovery_stage;
extern int vpin_recovery_open(void),vpin_recovery_check(void),vpin_recovery_close(void),vn_recovery_observe_idle(unsigned);
extern int vpin_exit_observed(void),vn_recovery_observe(unsigned);
static uint32_t ui_status=BC_MAGIC,ui_stop_epoch;
/* Low 8 bits stage; remaining bits numeric error only. One atomic word. */
static uint32_t startup_diagnostic;
enum { SD_PIN=1,SD_CREATE=2,SD_JOIN=3,SD_START=4,SD_WORKER=5,SD_LOG=6,SD_CAPTURE=7,SD_PREPARE=8,SD_CONFIG=9,SD_LINK=10,SD_ARM=11,SD_BOUND=12 };
static void sd(unsigned stage,int rc){__atomic_store_n(&startup_diagnostic,((uint32_t)rc<<8)|stage,__ATOMIC_RELEASE);}
#include "../4b3aa/audit.h"
/* Internal positive token, NOT a file descriptor. No OS calls accept it. */
enum { MEMORY_LOG_TOKEN=0x564d4101 };
static MemoryAudit audit;
static unsigned audit_exported,audit_ack;
int vt_memory_record(int token,const char *key,uint32_t v){return token==MEMORY_LOG_TOKEN&&ma_record(&audit,key,v);}
static int session_log(void);
static uint32_t restore_flags;static uint32_t pid,attempt,phase,command,stop_req,beat,beat_seq,service_busy,seq,virt,retiring;
static int result=EAGAIN,fd=-1;static unsigned captured;
static uint64_t route_sample_at;
uint64_t dw_route_sample_at(void){return route_sample_at;}
static void *scratch;static const uint8_t zero[1024];
static uint64_t now(void){return (uint64_t)ksceKernelGetSystemTimeWide()/1000u;}
static uint32_t get(uint32_t *v){return __atomic_load_n(v,__ATOMIC_ACQUIRE);}
static void set(uint32_t *v,uint32_t n){__atomic_store_n(v,n,__ATOMIC_RELEASE);}
static int title_caller(void){SceUID i=ksceKernelGetProcessId();char t[32]={0};return i>0&&ksceKernelGetThreadId()==ksceKernelGetProcessMainThread(i)&&ksceKernelSysrootGetProcessTitleId(i,t,sizeof t)>=0&&vt_owner_title(t);}
static int caller(void){return title_caller()&&(!pid||(uint32_t)ksceKernelGetProcessId()==pid);}
static void publish_status(unsigned s){set(&ui_status,bc_status(s,p.plan.snapshot.count,recovery_journal.phase==BR_ARMED,rg_epoch(&service_gate)+1u));}
/* Capture only after independent kernel route readback and successful arm.
 * Immutable while the worker runs; the original owner cannot supply or
 * overwrite the snapshot. First generation is one, not zero. */
static int capture_recovery(void){
 BRRoute routes[BR_PEERS]={0};unsigned n=p.plan.snapshot.count;
 if(!captured||!virt||!n||n>BR_PEERS)return ESTALE;
 for(unsigned i=0;i<n;i++){
  routes[i].spec=(HRSpec){p.plan.snapshot.ip,p.plan.snapshot.peers[i].ip,base.index,virt,p.plan.owner};
  routes[i].installed=installed[i];
 }
 return br_capture(&recovery_journal,p.plan.owner,rg_epoch(&service_gate)+1u,&base,routes,n);
}
/* Numeric read-only status. Does not join workers, grant recovery or
 * let the UI enter the normal owner IPC. */
int vtBackgroundStatus(void){int saved;ENTER_SYSCALL(saved);int rc=-1;SceUID i=ksceKernelGetProcessId();char t[32]={0};
 if(i>0&&ksceKernelGetThreadId()==ksceKernelGetProcessMainThread(i)&&ksceKernelSysrootGetProcessTitleId(i,t,sizeof t)>=0&&(bs_ui_title(t)||vt_owner_title(t)))rc=(int)get(&ui_status);
 EXIT_SYSCALL(saved);return rc;}
int vtBackgroundStartDiagnostic(void){int saved;ENTER_SYSCALL(saved);int rc=-1;SceUID i=ksceKernelGetProcessId();char t[32]={0};
 if(i>0&&ksceKernelGetThreadId()==ksceKernelGetProcessMainThread(i)&&ksceKernelSysrootGetProcessTitleId(i,t,sizeof t)>=0&&(bs_ui_title(t)||vt_owner_title(t)))rc=(int)get(&startup_diagnostic);
 EXIT_SYSCALL(saved);return rc;}
static int reap_locked(void);
static uint32_t start_busy;
static LaunchHandoff launch;
static SameOwner same_owner;
static unsigned last_start_ticket,launch_cancelled;
static int reusable(void);
static int audit_ready(void);
static int ui_caller(void){SceUID i=ksceKernelGetProcessId();char t[32]={0};return i>0&&ksceKernelGetThreadId()==ksceKernelGetProcessMainThread(i)&&ksceKernelSysrootGetProcessTitleId(i,t,sizeof t)>=0&&bs_ui_title(t);}
/* The UI may request graceful stop of the observed generation only.
 * It does not call DC_STOP, alter routes, or enter the carrier IPC. */
int vtBackgroundRequestStop(uint32_t observed){int saved;ENTER_SYSCALL(saved);int rc=EACCES;
 if(ui_caller()){rc=EBUSY;if(!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){unsigned epoch=0;rc=bc_stop(observed,get(&ui_status),&epoch);if(rc&&(launch.state==LH_READY||launch.state==LH_CHILD)&&bc_valid(observed)&&observed==get(&ui_status)&&
   bc_state(observed)!=BS_RECOVERY_REQUIRED){epoch=bc_epoch(observed);rc=0;}
   if(!rc){set(&ui_stop_epoch,epoch);launch_cancelled=1;so_cancel(&same_owner);}set(&start_busy,0);}}
 EXIT_SYSCALL(saved);return rc;}
int vtBackgroundShouldStop(void){int saved;ENTER_SYSCALL(saved);int rc=-1;
 if(caller()&&pid&&!vpin_check(pid))rc=get(&ui_stop_epoch)==rg_epoch(&service_gate)+1u;
 else if(title_caller()&&!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){
  if(launch.state==LH_CHILD&&lh_match(&launch,launch.ticket,ksceKernelGetProcessId(),ksceKernelGetThreadId())){
   if(launch_cancelled)rc=1;
   else if((bc_state(get(&ui_status))==BS_OFF||bc_state(get(&ui_status))==BS_RESTORED))rc=0;
  }
  set(&start_busy,0);
 }
 EXIT_SYSCALL(saved);return rc;}
/* Explicit independent reap, distinct from read-only status. Same lock
 * as start and owner phase. No native rearm on a failed worker. */
int vtBackgroundReap(void){int saved;ENTER_SYSCALL(saved);int rc=EACCES;
 if(ui_caller()){rc=EBUSY;if(!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){rc=reap_locked();set(&start_busy,0);}}
 EXIT_SYSCALL(saved);return rc;}
static int launch_idle(void){unsigned x=bc_state(get(&ui_status));return x==BS_OFF||x==BS_RESTORED;}
#ifdef VT_SIMPLE_OWNER
#include <psp2kern/kernel/modulemgr.h>
#include <taihen.h>
extern int module_get_export_func(SceUID,const char *,uint32_t,uint32_t,uintptr_t *);
extern int vt_sleep_inspect(void);
extern unsigned vt_sleep_event(void);
/* Exact matched resident module, kernel-only entry. The UI supplies a
 * scratch buffer, never a PID or a proof bit. Old launch identity is read
 * exclusively from the kernel's reservation under start_busy. */
static int simple_release_launch(void *scratch){
 if(!scratch||pid||get(&ui_status)!=BC_MAGIC||launch.state!=LH_CHILD||audit.state!=MA_EMPTY||!vt_sleep_inspect())return ESTALE;
 uintptr_t entry=0;uint32_t nid=0;SceKernelModuleName name={0};unsigned shell=vt_sleep_event();
 if(module_get_export_func(KERNEL_PID,"VitaNativeSleep63",0x6d9578aeu,0x6b8082e8u,&entry)<0||!entry||ksceKernelGetModuleInfoMinByAddr(KERNEL_PID,(const void *)(entry&~1u),&nid,NULL,&name)<0||!nid||memcmp(name.s,"VitaNativeSleep63",sizeof "VitaNativeSleep63")||!vt_sleep_inspect()||vt_sleep_event()!=shell)return ESTALE;
 int (*release)(unsigned,unsigned,unsigned,void *)=(void *)entry;
 int rc=release(launch.pid,launch.tid,shell,scratch);if(rc)return rc;
 /* The native owner is now released. This assignment cannot fail. Do not
  * leave LH_CHILD stranded after a later shell transition. */
 launch.state=LH_IDLE;launch.pid=launch.tid=0;launch_cancelled=0;set(&ui_stop_epoch,0);so_reset(&same_owner);return 0;
}
#endif
/* Gate actions are deliberately separate from native route mutation.
 * No reset on ambiguous launcher failure or missing child. */
int vtBackgroundHandoff(unsigned op,unsigned ticket){int saved;ENTER_SYSCALL(saved);int rc=-EACCES;
#ifdef VT_SIMPLE_OWNER
 if(op==8){if(ui_caller()&&!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){rc=-simple_release_launch((void *)(uintptr_t)ticket);set(&start_busy,0);}EXIT_SYSCALL(saved);return rc;}
#endif
#ifdef VT_MANUAL_RETIRE
 /* BG91 owns a separate permanent native descriptor, not the old
  * dynamic worker. Acknowledge cancellation only from its exact child
  * main thread; never clear the reservation or grant a new owner. */
 if(op==6||op==7){
  if((op==6?title_caller():ui_caller())&&!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){
   if(!pid&&get(&ui_status)==BC_MAGIC&&launch.state==LH_CHILD&&audit.state==MA_EMPTY){
    if(op==7&&!ticket)rc=launch_cancelled?1:0;
    else if(op==6&&launch_cancelled&&lh_match(&launch,ticket,ksceKernelGetProcessId(),ksceKernelGetThreadId())){launch_cancelled=0;set(&ui_stop_epoch,0);rc=0;}
   }
   set(&start_busy,0);
  }
  EXIT_SYSCALL(saved);return rc;
 }
#endif
 if((op<=2?ui_caller():title_caller())&&op<=5){rc=-EBUSY;if(!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){
  unsigned a=ksceKernelGetProcessId(),b=ksceKernelGetThreadId();
  switch(op){case 0:rc=lh_reserve(&launch,a,b,launch_idle()&&(audit.state==MA_EMPTY||audit_ack));if(rc>0)launch_cancelled=0;break;
   case 1:case 2:rc=-lh_picker_done(&launch,ticket,a,b,op==1);break;
   case 3:rc=lh_claim(&launch,a,b);if(rc>0)so_reset(&same_owner);break;
   case 4:rc=-lh_finish(&launch,ticket,a,b,launch_idle());if(!rc)so_reset(&same_owner);break;
   case 5:{
    unsigned epoch=bc_epoch(get(&ui_status));
    rc=-EACCES;
    if(launch.state==LH_CHILD&&lh_match(&launch,ticket,a,b)&&ticket==last_start_ticket&&caller()&&
       reusable()&&bc_state(get(&ui_status))==BS_RESTORED&&audit_ready()&&audit.epoch==epoch&&
       so_arm(&same_owner,ticket,epoch,a,b,1,launch_cancelled||get(&ui_stop_epoch)!=0,(!audit_ack&&!audit_exported)||(audit_ack&&audit_exported==audit.used)))rc=0;
    break;}
   }
  set(&start_busy,0);
 }}EXIT_SYSCALL(saved);return rc;}
int vtBackgroundLaunchState(void){int saved;ENTER_SYSCALL(saved);int rc=-EACCES;
 if(ui_caller()||title_caller()){rc=-EBUSY;if(!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){rc=(int)launch.state;set(&start_busy,0);}}
 EXIT_SYSCALL(saved);return rc;}
static int reusable(void){return get(&phase)==DC_RESTORED&&rb_reusable(&session,&worker)&&rg_drained(&service_gate);}
/* Separate first-failure numeric slots, no keys, addresses or pointers.
 * The route service writes route/query slots; the worker writes proof/mail.
 * The slots survive cleanup so a later restoration failure cannot mask the
 * initiating fault. Atomic stores and loads avoid concurrent read races. */
#include "drain_observe.h"
static DrainObserve drain_obs;
extern unsigned vn_drain_mask(void);
extern int vn_cancel_pending(void);
static unsigned cancel_manager,cancel_edge;
static uint32_t diag_proof,diag_mail,diag_mail_elapsed,diag_query,diag_query_rc,diag_route,diag_age;
static uint32_t retire_query,retire_query_rc,retire_route,retire_mail_fault,retire_rebased;
static void first(uint32_t *p,uint32_t value){uint32_t zero=0;if(value)(void)__atomic_compare_exchange_n(p,&zero,value,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);}
extern int vt_sleep_inspect(void),vt_sleep_live(void),vt_sleep_claim(void),vt_sleep_start_allowed(void);
/* Worker thread only, outside IPC locks; do not run network cleanup
 * during the suspended/unready interval. No elapsed-time fallback. */
static void sleep_retire_wait(void){while(!vt_sleep_inspect())ksceKernelDelayThread(100000);}
static int current(void){return !get(&stop_req)&&!vpin_check(pid)&&(uint32_t)(now()-get(&beat))<2000u;}
static int proof_current(unsigned phase){if(!vt_sleep_live()){first(&diag_proof,phase|4);return 0;}if(get(&stop_req)){first(&diag_proof,phase|1);return 0;}if(vpin_check(pid)){first(&diag_proof,phase|2);return 0;}uint32_t age=(uint32_t)(now()-get(&beat));if(age>=2000u){first(&diag_proof,phase|3);first(&diag_age,age);return 0;}return 1;}
/* Only the serialized route service records query failure. Preserve zero
 * as a meaningful raw result (no matching reply before retry limit). */
static int query_fail(unsigned stage,int rc){if(get(&phase)==DC_QUIET){if(!get(&retire_query)){set(&retire_query_rc,(uint32_t)rc);first(&retire_query,stage);}return 0;}if(!get(&diag_query)){__atomic_store_n(&diag_query_rc,(uint32_t)rc,__ATOMIC_RELEASE);first(&diag_query,stage);}return 0;}
static int route_fail(unsigned stage){first(get(&phase)==DC_QUIET?&retire_route:&diag_route,stage);return 0;}
/* Reuse the proven kernel AF_ROUTE receive-in-pinned-user-context ABI.
 * Only the five addresses from the immutable public plan may be queried. */
static int peer_address(uint32_t ip){
 for(unsigned i=0;i<p.plan.snapshot.count;i++)if(p.plan.snapshot.peers[i].ip==ip)return 1;
 return 0;
}
static int query(uint32_t ip,int def,const char *name,Detail *d){
 if(!vt_sleep_inspect())return 0;
 if(!scratch||seq==UINT32_MAX||(def?ip!=0:(!ip||(ip!=p.plan.snapshot.ip&&!peer_address(ip)&&ip!=p.control&&!nu_contains(&p.relays,ip)))))return 0;
 uint32_t s=++seq;uint8_t q[RH+32] __attribute__((aligned(4))),b[RCAP] __attribute__((aligned(4)));unsigned n=request(q,!def,s);w32(q+RH+4,ip);memset(d,0,sizeof *d);
 int f=ksceNetSocket("vtd_route",17,SCE_NET_SOCK_RAW,0);if(f<0)return query_fail(1,f);int nb=1,ok=0,stage=2,raw=ksceNetSetsockopt(f,SCE_NET_SOL_SOCKET,SCE_NET_SO_NBIO,&nb,sizeof nb);
 if(!raw){stage=3;raw=ksceNetSend(f,q,n,SCE_NET_MSG_DONTWAIT);if(raw==(int)n){stage=4;raw=0;for(unsigned j=0;j<40;j++){int rc=ksceNetRecv(f,scratch,sizeof b,SCE_NET_MSG_DONTWAIT);if(rc==0||rc==-35||(uint32_t)rc==(uint32_t)SCE_NET_ERROR_EWOULDBLOCK){ksceKernelDelayThread(1000);continue;}if(rc<0||rc>(int)sizeof b){stage=5;raw=rc;break;}int cp=ksceKernelMemcpyUserToKernel(b,scratch,rc);if(cp){stage=6;raw=cp;break;}int z=hr_parse(b,rc,s,name,d);if(!z)continue;ok=z==1;if(!ok){stage=7;raw=z;}break;}}}
 int close=ksceNetClose(f);if(close)return query_fail(8,close);return ok?1:query_fail(stage,raw);
}
static int relay_underlay(void *ctx,uint32_t ip){(void)ctx;Detail d={0};return (query(ip,0,"wlan0",&d)&&mr_same(&base,&d))||route_fail(3);}
static int underlay(void){Detail d={0};if(!captured||!query(0,1,"wlan0",&d)||!mr_same(&base,&d))return route_fail(1);if(!query(p.control,0,"wlan0",&d)||!mr_same(&base,&d))return route_fail(2);return nu_verify(&p.relays,relay_underlay,NULL)||route_fail(3);}
static int fallback(void){
 Detail d={0};if(!underlay()||!query(p.plan.snapshot.ip,0,"wlan0",&d)||!mr_same(&base,&d))return 0;
 for(unsigned i=0;i<p.plan.snapshot.count;i++)if(!query(p.plan.snapshot.peers[i].ip,0,"wlan0",&d)||!mr_same(&base,&d))return 0;
 return 1;
}
static int check_route(unsigned op,unsigned *idx){
 *idx=0;Detail d={0};if(op==RM_CAPTURE){if(captured||!query(0,1,"wlan0",&base)||!mr_default(&base,base.index))return EACCES;captured=1;return fallback()?0:ESTALE;}
 if(op==RM_RESTORE){
  /* Independently read the new baseline; never consume a user-supplied
   * gateway or route. Live path continues to require original baseline. */
  Detail prior=base,fresh={0},last={0};
  if(!captured||!query(0,1,"wlan0",&fresh)||!rebase_default(&fresh,prior.index,virt))return ESTALE;
  base=fresh;
  if(!fallback()||!fallback()||!query(0,1,"wlan0",&last)||!mr_same(&fresh,&last)){
   base=prior;return ESTALE;
  }
  retire_rebased=!mr_same(&prior,&fresh);return 0;
 }
 if(op!=RM_LIVE||!underlay())return ESTALE;
 unsigned index=virt;
 for(unsigned i=0;i<p.plan.snapshot.count;i++){
  uint32_t peer=p.plan.snapshot.peers[i].ip;
  if(!query(peer,0,"other0",&d)){route_fail(4);return ESTALE;}
  HRSpec spec={p.plan.snapshot.ip,peer,base.index,d.index,p.plan.owner};
  if(!hr_exact(&spec,&d)||(index&&index!=d.index)||(virt&&!mr_same(&installed[i],&d))){route_fail(5);return ESTALE;}
  index=d.index;
  if(!virt)installed[i]=d;
 }
 virt=index;*idx=virt;return 0;
}
/* Emergency route-only adapter in a fresh UI main-thread syscall context.
 * This uses the existing kernel route socket and the old kernel journal;
 * it accepts no destination, interface index, route flags or owner from UI.
 * Explicitly requires OS exit evidence, sealed admission and worker join.
 * No native admin/crypto channel reopening. */
static int recover_guard(void *ctx,uint64_t owner,uint32_t epoch,unsigned index){if(!vt_sleep_inspect())return 0;(void)ctx;
 return ui_caller()&&vpin_recovery_check()&&recovery_eligible&&vpin_exit_observed()&&wj_state(&worker)==WJ_JOINED&&worker.uid==-1&&
    vs_state(&session)==VS_QUARANTINED&&rg_drained(&service_gate)&&!get(&service_busy)&&get(&retiring)&&
    owner==p.plan.owner&&epoch==rg_epoch(&service_gate)+1u&&index==virt&&vn_recovery_observe(index);
}
static int recover_underlay(void *ctx,const Detail *b){(void)ctx;return mr_same(b,&base)&&underlay();}
static int recover_read(void *ctx,uint32_t ip,Detail *d){(void)ctx;
 if(!peer_address(ip)||!query(ip,0,"other0",d))return 0;
 if(d->index==virt&&d->name_match)return BR_OWNED;
 return query(ip,0,"wlan0",d)&&mr_same(d,&base)?BR_FALLBACK:0;
}
static int recover_delete(void *ctx,const HRSpec *spec,const Detail *expected){(void)ctx;
 Detail d={0};if(!recover_guard(NULL,spec->owner,recovery_journal.epoch,spec->virt)||!underlay()||
   recover_read(NULL,spec->peer,&d)!=BR_OWNED||!hr_exact(spec,&d)||!mr_same(expected,&d)||seq==UINT32_MAX)return ESTALE;
 uint32_t s=++seq;uint8_t q[RH+68] __attribute__((aligned(4))),b[RCAP] __attribute__((aligned(4)));
 unsigned n=hr_request(spec,HR_DEL,s,q,sizeof q);if(!n)return EINVAL;
 int f=ksceNetSocket("vtd_recovery",17,SCE_NET_SOCK_RAW,0);if(f<0)return EIO;int nb=1,rc=EIO;
 if(!ksceNetSetsockopt(f,SCE_NET_SOL_SOCKET,SCE_NET_SO_NBIO,&nb,sizeof nb)&&
    recover_guard(NULL,spec->owner,recovery_journal.epoch,spec->virt)&&ksceNetSend(f,q,n,SCE_NET_MSG_DONTWAIT)==(int)n){
  for(unsigned j=0;j<40;j++){int k=ksceNetRecv(f,scratch,sizeof b,SCE_NET_MSG_DONTWAIT);
   if(k==0||k==-35||(uint32_t)k==(uint32_t)SCE_NET_ERROR_EWOULDBLOCK){ksceKernelDelayThread(1000);continue;}
   if(k<0||k>(int)sizeof b||ksceKernelMemcpyUserToKernel(b,scratch,k))break;
   int a=hr_ack(b,k,HR_DEL,s);if(!a)continue;rc=a==1?0:EIO;break;
  }
 }
 return ksceNetClose(f)?EIO:rc;
}
/* Build-only, deliberately not exported. Final alias/flag restore and
 * independent retained driver proof must exist before wiring this call. */
int vt_recover_routes_internal(void *u,uint32_t cap){
 if(!ui_caller()||!u||cap!=sizeof zero||scratch||!recovery_eligible||recovery_progress.state!=RR_PENDING)return EACCES;
 uintptr_t x=(uintptr_t)u;SceUID process=ksceKernelGetProcessId();
 if((x&3u)||x>UINTPTR_MAX-cap)return EACCES;
 SceUID a=ksceKernelFindProcMemBlockByAddr(process,u,0),b=ksceKernelFindProcMemBlockByAddr(process,(void *)(x+cap-1),0);
 if(a<0||a!=b||ksceKernelMemcpyKernelToUser(u,zero,cap))return EACCES;
 scratch=u;BROps ops={NULL,recover_guard,recover_underlay,recover_read,recover_delete,NULL,NULL};
 int rc=rr_remove_routes(&recovery_progress,&recovery_journal,&ops);scratch=NULL;
 if(ksceKernelMemcpyKernelToUser(u,zero,cap)){recovery_progress.state=RR_FAILED;rc=ESTALE;}
 return rc; /* Never changes DC_FAILED or admits reconnect. */
}
/* Internal transaction operations, only a future reviewed wrapper can
 * expose them. User supplies scratch, not mutation parameters. All calls
 * are serialized with the native start/reap lock. A successful emergency
 * restore does not establish software or firmware queue reuse. */
static int recovery_scratch(void *u,uint32_t cap){uintptr_t x=(uintptr_t)u;SceUID process=ksceKernelGetProcessId();if(!u||cap!=sizeof zero||(x&3u)||x>UINTPTR_MAX-cap)return 0;
 SceUID a=ksceKernelFindProcMemBlockByAddr(process,u,0),b=ksceKernelFindProcMemBlockByAddr(process,(void *)(x+cap-1),0);return a>=0&&a==b&&!ksceKernelMemcpyKernelToUser(u,zero,cap);}
static int peer_fallback(void){Detail d={0};if(!underlay())return 0;for(unsigned i=0;i<p.plan.snapshot.count;i++)if(!query(p.plan.snapshot.peers[i].ip,0,"wlan0",&d)||!mr_same(&base,&d))return 0;return 1;}
static int recovery_identity(unsigned idle){return ui_caller()&&vpin_recovery_check()&&recovery_eligible&&vpin_exit_observed()&&wj_state(&worker)==WJ_JOINED&&worker.uid==-1&&vs_state(&session)==VS_QUARANTINED&&rg_drained(&service_gate)&&get(&retiring)&&(idle?vn_recovery_observe_idle(virt):vn_recovery_observe(virt));}
int vt_recovery_transaction_internal(unsigned op,void *u,uint32_t cap){
 if(!ui_caller()||op>RU_COMMIT||__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL))return EBUSY;
 int rc=EACCES;
 if(!recovery_eligible||recovery_progress.state==RR_FAILED||scratch||!recovery_scratch(u,cap))goto out;
 if(op==0){if(recovery_stage||wj_state(&worker)!=WJ_JOINED)goto out;if(vpin_recovery_open()){rc=ESTALE;goto fail;}
  rc=vt_recover_routes_internal(u,cap);if(rc)goto fail;
  ARPlan plan={p.plan.snapshot.ip,recovery_journal.epoch,virt,base.index};
  if(!ar_valid(&plan)||!vpin_recovery_check()||ksceKernelMemcpyKernelToUser(u,&plan,sizeof plan)){rc=ESTALE;goto fail;}
  recovery_stage=1;goto out;
 }
 if(recovery_stage<1||recovery_stage>3||recovery_progress.state!=RR_ROUTES_RESTORED||!vpin_recovery_check())goto out;
 if(op==RU_ABORT){rc=ESTALE;goto fail;}
 if((op==1&&recovery_stage!=1)||(op==2&&(recovery_stage<1||recovery_stage>2))||(op==3&&recovery_stage!=2)||(op==RU_COMMIT&&recovery_stage!=3))goto out;
 scratch=u;
 if(op==1){if(recovery_identity(0)&&peer_fallback())rc=0;}
 else if(op==2){if((recovery_identity(0)||recovery_identity(1))&&fallback()){recovery_stage=2;rc=0;}}
 else if(op==3||op==RU_COMMIT){if(recovery_identity(1)&&fallback()){recovery_stage=3;rc=0;}}
 scratch=NULL;
 if(ksceKernelMemcpyKernelToUser(u,zero,cap)||!vpin_recovery_check())rc=ESTALE;
 if(rc)goto fail;
 if(op==RU_COMMIT){if(vpin_recovery_close()){rc=ESTALE;goto fail;}recovery_stage=4;}
 goto out;
fail:recovery_stage=5;recovery_progress.state=RR_FAILED;(void)vpin_recovery_close();
out:set(&start_busy,0);return rc;
}
/* The candidate exports separate recovery calls, but mutation is disabled
 * in the default build. The retired driver rejects administrative ioctl;
 * do not bypass this by broadly reopening admin or packet callbacks.
 * Only enable the experiment after reviewing the firmware callback ABI. */
int vtBackgroundRecoveryState(void){int saved;ENTER_SYSCALL(saved);int rc=RU_UNAVAILABLE;
 if(ui_caller()&&!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){
  if(recovery_stage==4)rc=RU_NETWORK_CLEAN;else if(recovery_stage==5)rc=RU_FAILED;else if(recovery_stage)rc=RU_RUNNING;
#ifdef VT_RECOVERY_MUTATION_EXPERIMENT
  else if(recovery_eligible&&recovery_progress.state==RR_PENDING&&wj_state(&worker)==WJ_JOINED)rc=RU_READY;
#endif
  set(&start_busy,0);
 }EXIT_SYSCALL(saved);return rc;}
int vtBackgroundRecover(unsigned op,void *u,uint32_t cap){int saved;ENTER_SYSCALL(saved);int rc=EACCES;
#ifdef VT_RECOVERY_MUTATION_EXPERIMENT
 rc=vt_recovery_transaction_internal(op,u,cap);
#else
 (void)op;(void)u;(void)cap;
#endif
 EXIT_SYSCALL(saved);return rc;}
#include "sleep_cancel.h"
extern unsigned vt_sleep_event(void);
static uint32_t sleep_cancel_word;
static int request_scope(unsigned op,unsigned *idx){uint32_t before=vt_sleep_event();if(!vt_sleep_inspect()||(op!=RM_RESTORE&&!vt_sleep_live()))return ESTALE;uint64_t at=now();RouteMail *q=rt_select(&route_mail,get(&stop_req)!=0,get(&phase)==DC_QUIET);int posted=rt_post(&route_mail,op,p.plan.owner,at,get(&stop_req)!=0,get(&phase)==DC_QUIET);if(posted){first(op==RM_RESTORE?&retire_mail_fault:&diag_mail,(op<<16)|(unsigned)posted);return ESTALE;}for(;;){if(!vt_sleep_inspect()||(op!=RM_RESTORE&&!vt_sleep_live())){
 uint32_t event=vt_sleep_event();
 if(op==RM_LIVE&&q==&route_mail.live&&sc_cancel(q,before,event))sleep_cancel_word=event;
 return ESTALE;
 }int rc=rm_take(q,now(),idx);if(rc!=EAGAIN){if(rc){first(op==RM_RESTORE?&retire_mail_fault:&diag_mail,(op<<16)|(unsigned)rc);if(op!=RM_RESTORE)first(&diag_mail_elapsed,(uint32_t)(now()-at));}return rc;}ksceKernelDelayThread(1000);}}
static int proof(void *ctx,uint64_t owner,unsigned *idx){(void)ctx;if(owner!=p.plan.owner){first(&diag_proof,0x10);return 0;}if(!proof_current(0x20))return 0;if(request_scope(RM_LIVE,idx)){first(&diag_proof,0x30);return 0;}return proof_current(0x40);}
static int wait_command(unsigned want,uint64_t begin){for(;;){if(!vt_sleep_live())return ESTALE;if(!current()||now()-begin>12000)return ESTALE;unsigned c=get(&command);if(c==want)return 0;if(c>want)return ESTALE;ksceKernelDelayThread(1000);}}
/* Fixed numeric results only. Append after native trace is sealed.
 * No secrets, addresses or arbitrary user data. */
static int cleanup_log(const char *name,int value){return vt_memory_record(fd,name,(uint32_t)value);}
#include "wake_relink.h"
#include "sleep_retire.h"
extern unsigned vt_sleep_event(void);
extern unsigned vn_wake_relink(unsigned);
#include "kernel_probe.inc"
static int run(SceSize n,void *arg){(void)n;(void)arg;unsigned idx=0,proofs=0;int rc=0,prepared=0,quiet=0,restored=0,abort_seen=0,timeout_seen=0,expired_seen=0,offline_seen=0;unsigned wake_link=WL_SKIP,sleep_seen=0,sleep_retired=0;sleep_cancel_word=0;uint32_t initial_event=vt_sleep_event(),sleep_event=0;
 sd(SD_WORKER,0);if(!vt_sleep_live()||!current()){rc=ESTALE;sd(SD_WORKER,rc);goto done;}
 /* Background app can read files but may not create them. Use the
  * already existing kernel worker context, not a new privilege bridge.
  * Still require a valid, exclusive log before any native preparation. */
 sd(SD_LOG,0);fd=session_log();if(fd<0){sd(SD_LOG,fd);fd=-1;rc=EIO;goto done;}
 sd(SD_CAPTURE,0);if((rc=request_scope(RM_CAPTURE,&idx))){sd(SD_CAPTURE,rc);goto done;}
 sd(SD_PREPARE,0);if(!vt_sleep_live()){rc=ESTALE;goto done;}prepared=1;rc=dw_prepare(&p.plan,pid,p.nonce,fd,proof,NULL);if(rc){sd(SD_PREPARE,rc);goto done;}
 sd(SD_CONFIG,0);if(!vt_sleep_live()){rc=ESTALE;goto done;}rc=dw_config();if(rc){sd(SD_CONFIG,rc);goto done;}set(&phase,DC_ATTACHED);
 sd(SD_LINK,0);if((rc=wait_command(DC_LINK,now()))||(rc=dw_link())){sd(SD_LINK,rc);goto done;}
 set(&phase,DC_LINKED);
 sd(SD_ARM,0);if((rc=wait_command(DC_ARM,now()))||(rc=dw_arm())){sd(SD_ARM,rc);goto done;}
 if((rc=capture_recovery())||(rc=vs_active(&session))){sd(SD_ARM,rc);goto done;}
 set(&phase,DC_ACTIVE);
 Drain42 drain={0};unsigned draining=0,announced=0,cancelled=0;
resume_active:
 for(;;){
  if(!vt_sleep_live()){
   sleep_event=vt_sleep_event();
   sleep_seen=sr_candidate(initial_event,sleep_event,announced,draining||get(&command)==DC_DRAIN,!vpin_check(pid),
    get(&ui_stop_epoch)||get(&command)==DC_STOP,
    sc_clean(sleep_cancel_word,sleep_event,get(&diag_proof),dw_scope_fault(),get(&diag_mail),get(&diag_query),get(&diag_route),vn_guard_fault()),rt_drained(&route_mail));
   rc=ESTALE;break;
  }
  if(!vt_sleep_live())continue;
  if(get(&command)==DC_STOP||!current())break;
  if(get(&command)==DC_DRAIN&&!cancelled){
   if(!draining){d42_begin(&drain,now());draining=1;drain_obs.stage=1;}
   rc=vn_cancel_pending();
   if(rc==EBUSY||rc==EAGAIN){if(now()-drain.begin>=5000){rc=ETIMEDOUT;drain_obs.stage=8;break;}ksceKernelDelayThread(1000);continue;}
   if(rc){drain_obs.stage=8;break;}
   cancelled=1;
  }
  rc=vl_bound();if(!rc){rc=dw_step();if(!rc&&!announced){publish_status(BS_CONNECTED);announced=1;sd(SD_BOUND,0);}}if(rc&&rc!=EAGAIN&&rc!=EBUSY)break;
  if(get(&command)==DC_DRAIN&&cancelled){
   V42Snapshot snap={0};int idle=0;int v=vn_snapshot(&snap,&idle);
   if(v&&v!=EBUSY&&v!=EAGAIN){drain_obs.stage=2;drain_obs.last_rc=(unsigned)v;rc=v;break;}
   if(!v){cancel_manager=(unsigned)snap.cancelled_manager;cancel_edge=(unsigned)snap.cancelled_edge;}
   uint64_t obs_now=now();unsigned changed=!v&&idle&&snap.empty&&drain.have&&!d42_same(&drain.observed,&snap);
   int d=d42_poll(&drain,obs_now,!v,idle,&snap);
   do_sample(&drain_obs,obs_now,v,idle,snap.empty,vn_drain_mask(),changed,drain.have?(unsigned)(obs_now-drain.anchor):0);
   if(d==D42_FAIL){drain_obs.stage=3;rc=ETIMEDOUT;break;}
   if(d==D42_READY){drain_obs.stage=4;set(&phase,DC_FROZEN);uint64_t at=now();
    while(get(&command)==DC_DRAIN&&current()&&now()-at<2000)ksceKernelDelayThread(1000);
    if(get(&command)==DC_DRAIN_ACK&&current()){
     V42Snapshot last={0};int empty=0;int v2=vn_late_empty();if(!v2)v2=vn_snapshot(&last,&empty);
     drain_obs.last_rc=(unsigned)v2;if(!v2&&d42_commit(&drain,now(),1,empty,&last)==D42_READY){drain_obs.stage=5;software_drained=1;rc=0;}else {drain_obs.stage=6;rc=ESTALE;}
    }else {drain_obs.stage=7;rc=get(&command)==DC_STOP?ECANCELED:ETIMEDOUT;}
    break;
   }
  }
  ksceKernelDelayThread(1000);
 }
 /* The interrupted proof may return directly from dw_step before the
  * loop's next power-event check. Classify that exact case here. */
 if(!vt_sleep_live()){
  sleep_event=vt_sleep_event();
  /* Cover both loop-boundary and interrupted dw_step/heartbeat paths.
   * Stop wins; never re-enter a dead native owner. */
  if(announced&&!draining&&!get(&ui_stop_epoch)&&get(&command)==DC_ARM&&resume_to_offline(initial_event)){
   initial_event=vt_sleep_event();sleep_event=sleep_seen=sleep_cancel_word=0;rc=0;goto resume_active;
  }
  sleep_event=vt_sleep_event();
  sleep_seen=sr_candidate(initial_event,sleep_event,announced,draining||get(&command)==DC_DRAIN,!vpin_check(pid),
   get(&ui_stop_epoch)||get(&command)==DC_STOP,
   sc_clean(sleep_cancel_word,sleep_event,get(&diag_proof),dw_scope_fault(),get(&diag_mail),get(&diag_query),get(&diag_route),vn_guard_fault()),rt_drained(&route_mail));
 }
 /* Publish only after the worker has classified the wake. The main
  * thread may now close transports and enter the original finish path. */
 if(sleep_event)set(&retry_wake_finished,sleep_event);
 /* Only a live, fully bound session explicitly stopped before drain.
  * Heartbeat loss, interrupted drain, setup failure, native fault and
  * owner death remain quarantined. No transport pump during cleanup. */
 abort_seen=announced&&!draining&&get(&command)==DC_STOP&&current()&&
   (!rc||rc==EAGAIN||rc==EBUSY)&&!vn_guard_fault()&&!dw_scope_fault();
 timeout_seen=tr_candidate(announced,draining,!vpin_check(pid),rc,
   get(&diag_proof),get(&diag_mail),dw_scope_fault(),get(&diag_query),
   get(&diag_route),vn_guard_fault(),&route_mail);
 expired_seen=er_candidate(announced,draining,!vpin_check(pid),rc,
   dw_scope_fault(),dw_scope_reason(),dw_scope_read_age(),get(&diag_proof),
   get(&diag_mail),get(&diag_query),get(&diag_route),vn_guard_fault(),&route_mail);
 offline_seen=of_candidate(announced,draining,!vpin_check(pid),rc,
   dw_scope_fault(),get(&diag_proof),get(&diag_mail),get(&diag_query),
   get(&diag_route),vn_guard_fault(),(int32_t)get(&diag_query_rc),&route_mail);
 if(!rc||rc==EAGAIN||rc==EBUSY)rc=(software_drained||(!draining&&get(&command)==DC_STOP))?0:ESTALE;
done:
 sleep_retire_wait();
 publish_status(BS_STOPPING);
 if(vs_retiring(&session)){rc=EIO;timeout_seen=expired_seen=offline_seen=sleep_seen=0;}
 set(&stop_req,1);if(prepared){for(unsigned i=0;i<2000;i++){if(get(&service_busy)||!vt_sleep_inspect()){ksceKernelDelayThread(1000);continue;}int s=dw_stop();if(!s&&dw_quiet()){quiet=1;break;}if(s!=EBUSY)break;ksceKernelDelayThread(1000);}}
 if(quiet&&!vt_sleep_live()&&virt&&!get(&service_busy)&&!vpin_check(pid)){
  wake_link=vn_wake_relink(virt);
  if(wake_link==WL_UNVERIFIED||wake_link==WL_EVENT_FAILED)rc=EIO;
 }
 if(quiet&&wake_link!=WL_UNVERIFIED&&wake_link!=WL_EVENT_FAILED){
  unsigned budget=qw_budget(abort_seen,quiet,!vpin_check(pid),rm_state(&mail)==RM_IDLE,
    !rc&&!get(&diag_proof)&&!get(&diag_mail)&&!get(&diag_query)&&!get(&diag_route)&&!dw_scope_fault());
  if(timeout_seen||expired_seen||offline_seen||sleep_seen)budget=QW_OFFLINE_MS;
  set(&phase,DC_QUIET);uint64_t end=now();
  while(qw_wait(end,now(),budget,!vpin_check(pid),get(&command)==DC_RESTORE)){ksceKernelDelayThread(10000);}
  sleep_retire_wait();if(get(&command)==DC_RESTORE&&!vpin_check(pid)&&!request_scope(RM_RESTORE,&idx))restored=1;else rc=EIO;}
 if(!restored&&!rc)rc=EIO;
 if(restored)proofs|=VS_ROUTE; /* helper performed own alias/flags readback;
   * kernel independently proved route fallback, not firmware queue drain. */
 
 /* No further route requests. Do not let a late helper service call
  * acquire a pin while retiring. Driver descriptor remains resident. */
 set(&retiring,1);rg_seal(&service_gate);
 /* A late service admitted before sealing must finish before its pin is
  * released. If it cannot finish, retain all shared resources. */
 for(unsigned i=0;i<2000&&!rg_drained(&service_gate);i++)ksceKernelDelayThread(1000);
 if(!rg_drained(&service_gate)){
  (void)vs_finish(&session,p.plan.owner,0,1);__atomic_store_n(&result,EBUSY,__ATOMIC_RELEASE);final_phase=DC_FAILED;publish_status(BS_RECOVERY_REQUIRED);wj_publish(&worker,ksceKernelGetThreadId(),EBUSY);ksceKernelExitThread(EBUSY);return EBUSY;
 }
 sleep_retire_wait();unsigned resident_idle=restored&&quiet?vn_resident_idle(virt,get(&restore_flags)):0;
 if(vn_resident_uncertain()){restored=0;rc=EIO;}
 proofs=rp_idle(proofs,restored,quiet,resident_idle,vn_resident_fault(),vn_resident_uncertain());
 vn_admin_retire();
 extern unsigned vn_scope_retired_boundary(void);
 unsigned retained=restored&&quiet&&resident_idle&&vn_resident_boundary();
 unsigned offline_retained=offline_seen&&restored&&quiet&&resident_idle&&
  (retained||vn_scope_retired_boundary())&&rg_drained(&service_gate)&&
  !get(&retire_query)&&!get(&retire_route)&&!get(&retire_mail_fault)&&
  !vn_final_tx(0)&&!vn_final_tx(4)&&rt_drained(&route_mail);
 boundary_ok=retained&&vn_final_tx(1)&&!vn_final_tx(4);
 discard_ok=abort_seen&&retained&&!software_drained&&!vn_final_tx(0)&&!vn_final_tx(4)&&
   !rc&&!get(&diag_proof)&&!get(&diag_mail)&&!get(&diag_query)&&!get(&diag_route)&&!dw_scope_fault();
 /* Only an independently restored, idle retained driver may recover
  * this exact read timeout. Preserve the initiating diagnostics. */
 timeout_retired=tr_retired(timeout_seen,quiet,restored,rg_drained(&service_gate),
   retained,vn_final_tx(0),vn_final_tx(4),get(&diag_query),get(&diag_route),&route_mail);
 expired_retired=er_retired(expired_seen,quiet,restored,rg_drained(&service_gate),
   retained,vn_final_tx(0),vn_final_tx(4),get(&diag_query),get(&diag_route),&route_mail);
 sleep_retired=sr_retired(sleep_seen,sleep_event,vt_sleep_event(),wake_link,quiet,restored,retained,
  rg_drained(&service_gate),rt_drained(&route_mail),
  sc_clean(sleep_cancel_word,sleep_event,get(&diag_proof),dw_scope_fault(),get(&diag_mail),get(&diag_query),get(&diag_route),vn_guard_fault())&&
  !get(&retire_query)&&!get(&retire_route)&&!get(&retire_mail_fault),get(&ui_stop_epoch)!=0,vn_final_tx(0),vn_final_tx(4));
 if(timeout_retired||expired_retired||offline_retained||sleep_retired){discard_ok=1;rc=0;}
 int exited=vpin_exit_observed();int life_rc=vl_retire(),pin_rc=vpin_close();
 recovery_eligible=wake_link!=WL_UNVERIFIED&&wake_link!=WL_EVENT_FAILED&&exited&&quiet&&!restored&&!life_rc&&!pin_rc&&recovery_journal.phase==BR_ARMED&&vn_resident_initial()&&vn_resident_active()&&!vn_resident_fault()&&!vn_resident_uncertain();
 if(quiet||!prepared){int logged=cleanup_log("cleanup_quiet",quiet);logged&=cleanup_log("cleanup_route_restored",restored);logged&=cleanup_log("cleanup_worker_rc",rc);logged&=cleanup_log("cleanup_life_rc",life_rc);logged&=cleanup_log("cleanup_pin_rc",pin_rc);logged&=cleanup_log("scope_fault",dw_scope_fault());logged&=cleanup_log("cancelled_plaintext_manager",cancel_manager);logged&=cleanup_log("cancelled_plaintext_edge",cancel_edge);logged&=cleanup_log("drain_samples",drain_obs.samples);logged&=cleanup_log("drain_busy",drain_obs.busy);logged&=cleanup_log("drain_not_idle",drain_obs.not_idle);logged&=cleanup_log("drain_not_empty",drain_obs.not_empty);logged&=cleanup_log("drain_changed",drain_obs.changed);logged&=cleanup_log("drain_gaps",drain_obs.gaps);logged&=cleanup_log("drain_max_stable",drain_obs.max_stable);logged&=cleanup_log("drain_max_gap",drain_obs.max_gap);logged&=cleanup_log("drain_last_mask",drain_obs.last_mask);logged&=cleanup_log("drain_all_mask",drain_obs.all_mask);logged&=cleanup_log("drain_stage",drain_obs.stage);logged&=cleanup_log("drain_last_rc",drain_obs.last_rc);logged&=cleanup_log("route_proof_fault",get(&diag_proof));logged&=cleanup_log("route_mail_fault",get(&diag_mail));logged&=cleanup_log("route_mail_elapsed_ms",get(&diag_mail_elapsed));logged&=cleanup_log("route_query_fault",get(&diag_query));logged&=cleanup_log("route_query_rc",get(&diag_query_rc));logged&=cleanup_log("route_scope_fault",get(&diag_route));logged&=cleanup_log("route_heartbeat_age_ms",get(&diag_age));logged&=cleanup_log("scope_refreshes",dw_scope_refreshes());logged&=cleanup_log("scope_reason",dw_scope_reason());logged&=cleanup_log("scope_wait_ms",dw_scope_wait());logged&=cleanup_log("scope_read_age_ms",dw_scope_read_age());logged&=cleanup_log("scope_age_max",dw_scope_age_max());logged&=cleanup_log("native_guard_fault",vn_guard_fault());logged&=cleanup_log("software_drained",software_drained);logged&=cleanup_log("resident_initial",vn_resident_initial());logged&=cleanup_log("resident_idle_observed",resident_idle);logged&=cleanup_log("resident_observation_fault",vn_resident_fault());logged&=cleanup_log("resident_active",vn_resident_active());logged&=cleanup_log("wake_link_result",wake_link);logged&=cleanup_log("sleep_retire_candidate",sleep_seen);logged&=cleanup_log("sleep_cancel_word",sleep_cancel_word);logged&=cleanup_log("sleep_retired",sleep_retired);
 const char *const names[3][9]={{"resident_attach_stage","resident_attach_read","resident_attach_type","resident_attach_rc","resident_attach_flags_valid","resident_attach_flags_low","resident_attach_flags_second","resident_attach_flags_high","resident_attach_os_flags"},{"resident_active_stage","resident_active_read","resident_active_type","resident_active_rc","resident_active_flags_valid","resident_active_flags_low","resident_active_flags_second","resident_active_flags_high","resident_active_os_flags"},{"resident_idle_stage","resident_idle_read","resident_idle_type","resident_idle_rc","resident_idle_flags_valid","resident_idle_flags_low","resident_idle_flags_second","resident_idle_flags_high","resident_idle_os_flags"}};
 for(unsigned i=0;i<3;i++){for(unsigned j=0;j<9;j++)logged&=cleanup_log(names[i][j],vn_resident_diag(i,j));}
 logged&=cleanup_log("offline_wait_candidate",offline_seen);logged&=cleanup_log("offline_scope_retired",offline_retained);logged&=cleanup_log("retire_rebased",retire_rebased);logged&=cleanup_log("retire_query_fault",get(&retire_query));logged&=cleanup_log("retire_query_rc",get(&retire_query_rc));logged&=cleanup_log("retire_route_fault",get(&retire_route));logged&=cleanup_log("retire_mail_fault",get(&retire_mail_fault));logged&=cleanup_log("expired_scope_retired",expired_retired);logged&=cleanup_log("live_timeout_retired",timeout_retired);logged&=cleanup_log("live_mail_final",rm_state(&mail));logged&=cleanup_log("retire_mail_final",rm_state(&route_mail.retire));logged&=cleanup_log("discard_resume_candidate",discard_ok);logged&=cleanup_log("resident_boundary",boundary_ok);logged&=cleanup_log("final_tx_empty",vn_final_tx(1));logged&=cleanup_log("final_tx_fault",vn_final_tx(4));
 if(fd>=0){/* VS_LOG means complete sealed audit in this memory-audit
     variant, NOT a claim of disk persistence. All other proofs unchanged. */
   if(!logged||!ma_seal(&audit)){rc=EIO;restored=0;}else proofs|=VS_LOG;
   fd=-1;}}
 if(!life_rc)proofs|=VS_IPC;
 if(!pin_rc)proofs|=VS_PIN;
 if(life_rc||pin_rc){rc=EIO;restored=0;}
 /* Never advertise reusable based on a user flag or pre-exit worker.
  * VS_NATIVE_DRAIN deliberately absent; independent worker join follows. */
 if(vs_finish(&session,p.plan.owner,proofs,!restored)){rc=EIO;restored=0;}
 __atomic_store_n(&result,rc,__ATOMIC_RELEASE);final_phase=restored?DC_RESTORED:DC_FAILED;
 if(wj_publish(&worker,ksceKernelGetThreadId(),rc)){final_phase=DC_FAILED;publish_status(BS_RECOVERY_REQUIRED);__atomic_store_n(&worker.state,WJ_FAILED,__ATOMIC_RELEASE);ksceKernelExitThread(EIO);return EIO;}
 if(!restored||rc)publish_status(BS_RECOVERY_REQUIRED);
 ksceKernelExitThread(rc);return rc;
}
static void abort_start(void){publish_status(BS_RECOVERY_REQUIRED);(void)vs_retiring(&session);(void)vs_finish(&session,p.plan.owner,0,1);}
extern int dw_recycle(const VSession *,const WorkerJoin *,unsigned,unsigned);
extern int vl_recycle(const VSession *,const WorkerJoin *);
extern int vpin_recycle(const VSession *,const WorkerJoin *);
static int recycle_dw(void *v,const VSession *s,const WorkerJoin *j,unsigned i,unsigned f){(void)v;return dw_recycle(s,j,i,f);}
static int recycle_vl(void *v,const VSession *s,const WorkerJoin *j){(void)v;return vl_recycle(s,j);}
static int recycle_vp(void *v,const VSession *s,const WorkerJoin *j){(void)v;return vpin_recycle(s,j);}
static int restart(const DCPlan *next){
 /* Rebind to a new authenticated main thread only after clean retirement. */
 if(get(&phase)!=DC_RESTORED||result||fd!=-1||scratch||get(&service_busy)||
    !tr_mail_rearm(&route_mail,timeout_retired)||(!software_drained&&!discard_ok)||
    next->plan.snapshot.ip!=p.plan.snapshot.ip||
    memcmp(next->plan.self_public,p.plan.self_public,32)||
    !memcmp(next->nonce,p.nonce,16))return EBUSY;
 ReconnectOps ops={NULL,recycle_dw,recycle_vl,recycle_vp};
 int rc=rc_recycle(&reconnect,&session,&worker,&service_gate,next->plan.owner,virt,get(&restore_flags),&ops);
 if(rc)return rc;
 cancel_manager=cancel_edge=0;memset(&drain_obs,0,sizeof drain_obs);diag_proof=diag_mail=diag_mail_elapsed=diag_query=diag_query_rc=diag_route=diag_age=retire_query=retire_query_rc=retire_route=retire_mail_fault=retire_rebased=0;final_phase=software_drained=captured=boundary_ok=discard_ok=timeout_retired=expired_retired=0;memset(&base,0,sizeof base);memset(&installed,0,sizeof installed);
 memset(&route_mail,0,sizeof route_mail);memset(&recovery_journal,0,sizeof recovery_journal);memset(&recovery_progress,0,sizeof recovery_progress);recovery_eligible=0;result=EAGAIN;
 set(&restore_flags,0);set(&phase,DC_WAIT);set(&command,0);set(&stop_req,0);set(&beat_seq,0);set(&retiring,0);set(&virt,0);
 return 0;
}
/* Next session may reuse memory only after the previous immutable
 * snapshot has been completely exported and acknowledged by the UI. */
static int session_log(void){
 if(audit.state!=MA_EMPTY){if(audit.state!=MA_SEALED||!audit_ack||audit_exported!=audit.used)return -EBUSY;memset(&audit,0,sizeof audit);}
 audit_ack=audit_exported=0;
 return ma_begin(&audit,rg_epoch(&service_gate)+1u)?MEMORY_LOG_TOKEN:-EIO;
}
/* All reads happen after independently joining the worker, with the same
 * start lock as the owner. Never copy live trace data, keys, or pointers. */
static int audit_ready(void){return wj_state(&worker)==WJ_JOINED&&worker.uid==-1&&audit.state==MA_SEALED&&audit.used&&audit.used<=MA_CAP;}
/* Called under the start lock. Only the matching retired child may
 * export while its one-shot continuation is armed; otherwise existing UI. */
static int audit_caller(void){
 if(!same_owner.armed)return ui_caller();
 unsigned a=ksceKernelGetProcessId(),b=ksceKernelGetThreadId(),e=bc_epoch(get(&ui_status));
 return caller()&&launch.state==LH_CHILD&&lh_match(&launch,launch.ticket,a,b)&&reusable()&&
        !launch_cancelled&&!get(&ui_stop_epoch)&&audit.epoch==e&&so_match(&same_owner,launch.ticket,e,a,b);
}
int vtBackgroundAuditInfo(void){int saved;ENTER_SYSCALL(saved);int rc=0;
 if((ui_caller()||title_caller())&&!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){if(audit_caller()&&audit_ready()&&!audit_ack)rc=(int)audit.used;set(&start_busy,0);}EXIT_SYSCALL(saved);return rc;}
int vtBackgroundAuditRead(unsigned epoch,unsigned offset,void *u,unsigned cap){int saved;ENTER_SYSCALL(saved);int rc=-EACCES;
 if((ui_caller()||title_caller())&&!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){
  unsigned n=0;uint8_t b[1024];
  if(audit_caller()&&audit_ready()&&!audit_ack&&offset<=audit_exported&&ma_read(&audit,epoch,offset,b,cap,&n)&&!ksceKernelMemcpyKernelToUser(u,b,n)){
   if(offset+n>audit_exported){audit_exported=offset+n;}
   rc=(int)n;
  }set(&start_busy,0);
 }EXIT_SYSCALL(saved);return rc;}
int vtBackgroundAuditAck(unsigned epoch){int saved;ENTER_SYSCALL(saved);int rc=-EACCES;
 if((ui_caller()||title_caller())&&!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){
  if(audit_caller()&&audit_ready()&&epoch==audit.epoch&&audit_exported==audit.used){audit_ack=1;rc=0;}
  set(&start_busy,0);
 }EXIT_SYSCALL(saved);return rc;}
static uint8_t plan_bytes[NU_MAX];static DCPlan next;
static int start(const void *u,uint32_t n){if(!vt_sleep_start_allowed())return EAGAIN;if(!title_caller()||!u||n<NP_HEADER+NU_TRAILER||n>NU_MAX||launch.state!=LH_CHILD||!lh_match(&launch,launch.ticket,ksceKernelGetProcessId(),ksceKernelGetThreadId()))return EACCES;if(rg_epoch(&service_gate)>=BC_MAX-1u)return EOVERFLOW;if(!reentry_allowed(1,caller(),rb_reusable(&session,&worker),get(&phase)==DC_RESTORED,rg_drained(&service_gate)))return EBUSY;if(ksceKernelMemcpyUserToKernel(plan_bytes,u,n)||!dc_decode(plan_bytes,n,&next))return EINVAL;if(audit.state!=MA_EMPTY&&(!audit_ack||audit.state!=MA_SEALED||audit_exported!=audit.used))return EBUSY;if(launch_cancelled)return ECANCELED;
 if(launch.ticket==last_start_ticket){
 if(!so_consume(&same_owner,launch.ticket,bc_epoch(get(&ui_status)),ksceKernelGetProcessId(),ksceKernelGetThreadId(),reusable(),launch_cancelled||get(&ui_stop_epoch)!=0,audit_ack&&audit_exported==audit.used))return EACCES;
 }if(__atomic_exchange_n(&attempt,1,__ATOMIC_ACQ_REL)){int r=restart(&next);if(r)return r;}if(!vt_sleep_claim())return EBUSY;if(vs_claim(&session,next.plan.owner,next.plan.snapshot.generation))return EBUSY;last_start_ticket=launch.ticket;p=next;set(&ui_stop_epoch,0);publish_status(BS_STARTING);pid=ksceKernelGetProcessId();sd(SD_PIN,0);int rc=vpin_open_current();if(rc){sd(SD_PIN,rc);(void)vpin_close();abort_start();return rc;}
 set(&beat,(uint32_t)now());sd(SD_CREATE,0);SceUID t=ksceKernelCreateThread("vtd_worker",run,0x40,0x10000,0,0,NULL);if(t<0){sd(SD_CREATE,t);(void)vpin_close();abort_start();return EIO;}sd(SD_JOIN,0);if(wj_begin(&worker,t)){sd(SD_JOIN,EIO);ksceKernelDeleteThread(t);(void)vpin_close();abort_start();return EIO;}sd(SD_START,0);rc=ksceKernelStartThread(t,0,NULL);if(rc<0){sd(SD_START,rc);ksceKernelDeleteThread(t);__atomic_store_n(&worker.state,WJ_FAILED,__ATOMIC_RELEASE);(void)vpin_close();abort_start();return EIO;}return 0;
}
static int service_admitted(void *u,uint32_t cap){if(!vt_sleep_inspect()||(!vt_sleep_live()&&get(&phase)!=DC_QUIET))return EAGAIN;if(get(&retiring))return caller()?EAGAIN:EACCES;if(!caller()||!pid||!u||cap!=sizeof zero)return EACCES;if(vpin_check(pid))return get(&retiring)?EAGAIN:EACCES;if(__atomic_exchange_n(&service_busy,1,__ATOMIC_ACQ_REL))return EBUSY;unsigned op=0,idx=0;int valid=0,fresh_diag=0;uint64_t owner=0;RouteMail *q=rt_select(&route_mail,get(&stop_req)!=0,get(&phase)==DC_QUIET);int rc=q?rm_claim(q,&op,&owner):EAGAIN;if(rc)goto out;
 uintptr_t x=(uintptr_t)u;rc=EACCES;if(owner!=p.plan.owner||(op==RM_RESTORE)!=(q==&route_mail.retire)||(x&3u)||x>UINTPTR_MAX-cap)goto reply;SceUID a=ksceKernelFindProcMemBlockByAddr(pid,u,0),b=ksceKernelFindProcMemBlockByAddr(pid,(const void *)(x+cap-1),0);if(a<0||a!=b||ksceKernelMemcpyKernelToUser(u,zero,cap))goto reply;
 fresh_diag=!get(&diag_query)&&!get(&diag_route);scratch=u;route_sample_at=now();rc=check_route(op,&idx);scratch=NULL;if(ksceKernelMemcpyKernelToUser(u,zero,cap)||vpin_check(pid))rc=ESTALE;else valid=1;
reply:if(rm_reply(q,rc,idx))rc=ESTALE;
 else if(of_delivered(op,rc,valid&&fresh_diag,1,get(&diag_query),get(&diag_route),(int32_t)get(&diag_query_rc)))rc=0;
out:set(&service_busy,0);return rc;
}
static int service(void *u,uint32_t cap){uint32_t e=rg_epoch(&service_gate);if(!caller())return EACCES;if(!rg_enter_at(&service_gate,e))return EAGAIN;int rc=service_admitted(u,cap);(void)rg_leave_at(&service_gate,e);return rc;}
static int advance(unsigned c){if(c!=DC_STOP&&(!vt_sleep_inspect()||(!vt_sleep_live()&&get(&phase)!=DC_QUIET)))return EAGAIN;if(!caller()||!pid||vpin_check(pid))return EACCES;unsigned s=get(&phase);uint32_t flags=0;if(s==DC_QUIET&&(c==DC_RESTORE||rf_decode(c,&flags))&&get(&command)!=DC_RESTORE){set(&restore_flags,flags);set(&command,DC_RESTORE);return 0;}if(c==DC_STOP){set(&command,c);return 0;}if(c==DC_DRAIN&&s==DC_ACTIVE&&get(&command)==DC_ARM){set(&command,c);return 0;}if(c==DC_DRAIN_ACK&&s==DC_FROZEN&&get(&command)==DC_DRAIN){set(&command,c);return 0;}if((c==DC_LINK&&s==DC_ATTACHED&&get(&command)==0)||(c==DC_ARM&&s==DC_LINKED&&get(&command)==DC_LINK)){set(&command,c);return 0;}return EINVAL;}
static int heartbeat(uint32_t n){
 if(!caller()||!pid||vpin_check(pid)||get(&stop_req)||!n||n!=get(&beat_seq)+1u)return ESTALE;
 if(!vt_sleep_live())return EAGAIN;
 if(!current())return ESTALE;
 if(!vt_sleep_live())return EAGAIN;
 set(&beat_seq,n);set(&beat,(uint32_t)now());return 0;}
int vtDynamicStart(const void *u,uint32_t n){int s;ENTER_SYSCALL(s);int rc=EBUSY;if(!__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL)){rc=start(u,n);set(&start_busy,0);}EXIT_SYSCALL(s);return rc;}
int vtDynamicService(void *u,uint32_t n){int s;ENTER_SYSCALL(s);int rc=service(u,n);EXIT_SYSCALL(s);return rc;}
int vtDynamicAdvance(unsigned c){int s;ENTER_SYSCALL(s);int rc=advance(c);EXIT_SYSCALL(s);return rc;}
int vtDynamicHeartbeat(uint32_t n){int s;ENTER_SYSCALL(s);int rc=heartbeat(n);EXIT_SYSCALL(s);return rc;}
static int wait_end(void *ctx,int uid,int *status){(void)ctx;SceUInt timeout=1000;int rc=ksceKernelWaitThreadEnd(uid,status,&timeout);if(!rc)return 0;return (uint32_t)rc==(uint32_t)SCE_KERNEL_ERROR_WAIT_TIMEOUT?EAGAIN:EIO;}
static int destroy(void *ctx,int uid){(void)ctx;return ksceKernelDeleteThread(uid)==0?0:EIO;}
static int reap_locked(void){
 unsigned s=wj_state(&worker);if(s==WJ_EXITING){WorkerJoinOps ops={NULL,wait_end,destroy};int rc=wj_reap(&worker,&ops);if(!rc){/* Native queue drain and rearm are still unproven. */if(rb_publish(&session,&worker,final_phase==DC_RESTORED&&!result,software_drained,vn_final_tx(1),boundary_ok,vn_final_tx(4))&&
    rb_publish_discard(&session,&worker,final_phase==DC_RESTORED&&!result,discard_ok,discard_ok,vn_final_tx(0),vn_final_tx(4))){(void)rp_join(&session,&worker);}set(&phase,final_phase);if(reusable()){memset(&recovery_journal,0,sizeof recovery_journal);publish_status(BS_RESTORED);}else publish_status(BS_RECOVERY_REQUIRED);}else if(rc!=EAGAIN){set(&phase,DC_FAILED);publish_status(BS_RECOVERY_REQUIRED);}}else if(s==WJ_FAILED){set(&phase,DC_FAILED);publish_status(BS_RECOVERY_REQUIRED);}
 return (int)get(&phase);
}
static int observed_phase(void){if(!title_caller()||!pid)return -1;if(__atomic_exchange_n(&start_busy,1,__ATOMIC_ACQ_REL))return (int)get(&phase);int rc=caller()?reap_locked():reusable()?DC_RESTORED:-1;set(&start_busy,0);return rc;}
int vtDynamicPhase(void){int s;ENTER_SYSCALL(s);int rc=observed_phase();EXIT_SYSCALL(s);return rc;}
int vtDynamicResult(void){int s;ENTER_SYSCALL(s);int rc=caller()&&pid?__atomic_load_n(&result,__ATOMIC_ACQUIRE):EACCES;if(!rc&&get(&phase)==DC_RESTORED&&!reusable())rc=EBUSY;EXIT_SYSCALL(s);return rc;}
