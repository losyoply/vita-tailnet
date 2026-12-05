/* BG78 user-side adapter. The caller has the authenticated current map,
 * and all chosen transports. This is a bounded two-Mac test fixture;
 * actual plan/mailbox support one to five peers. */
#include "pilot70-wire.h"
#include "../../release-service/multi78-wire.h"
#include "../forward-route.h"
#include "../../service-lifecycle/route-record.h"
#include "../../4b31a/mask-read.h"
#include <errno.h>
static Multi78Plan multi_plan;
static FreshRoute pilot_route;
static P69Message pilot_msg;
static SceUID pilot_log=-1;
static int pilot_n,pilot_fd=-1,pilot_changed,pilot_armed,pilot_attempted,pilot_pass;
static unsigned pilot_idx,pilot_wifi,pilot_passes;
static FFToken pilot_token;
extern int (*pilot_call)(void *,unsigned);
static int p81_cleanup,p81_wake=-1,p81_shell=-1;
static unsigned pilot_clean_retired;
static int pilot_epoch(void){if(p81_cleanup)return nap.event&&nap.event()==p81_wake&&vtWakeGate()==p81_shell&&vtBackgroundShouldStop()!=1;return vt_fresh_peer_live()&&nap.event&&nap.event()==(int)supervisor.native_epoch&&vtWakeGate()==supervisor.shell_epoch;}
static int pilot_alias(uint32_t ip,uint32_t mask){TestAddrReq r={0};if(address(pilot_fd,&r)||r.addr.len!=16||r.addr.family!=2||r.addr.addr!=__builtin_bswap32(ip))return 0;IfReq f={0};memcpy(f.name,"other0",7);uint32_t actual=0;return !sceNetSyscallIoctl(pilot_fd,0xc0206925u,&f)&&mask_read(f.u.bytes,16,&actual)&&actual==mask;}
static int pilot_owner(void *v,const FRPlan *p){(void)v;const NPPlan *q=&multi_plan.plan.network;
 if(!pilot_epoch()||p->virt!=pilot_idx||p->wifi!=pilot_wifi||p->token.serial!=pilot_token.serial||p->token.native!=pilot_token.native||p->token.shell!=pilot_token.shell||p->count!=q->count||p->own!=q->own||p->control!=q->control||memcmp(&p->relays,&multi_plan.plan.relays,sizeof p->relays))return 0;
 for(unsigned i=0;i<q->count;i++)if(p->peers[i]!=q->peers[i].ip)return 0;
 prepare(&post);int a=sceNetSyscallGetIfList(post.data,COUNT);prepare(&repeat);int b=sceNetSyscallGetIfList(repeat.data,COUNT);if(!valid(&post,a)||!valid(&repeat,b))return 0;uint32_t wf=0,of=0;
 return wake_final_index(&base,pilot_n,&post,a,&repeat,b,local_mac)==pilot_idx&&!query(pilot_fd,"wlan0",FLAGS,&wf)&&(wf&0x41)==0x41&&!query(pilot_fd,"other0",FLAGS,&of)&&(of&0x441)==0x41&&pilot_epoch();}
static int pilot_alias_proof(void *v,const FRPlan *p,int present){(void)v;TestAddrReq r={0};return pilot_epoch()&&(present?pilot_alias(p->own,UINT32_MAX):no_address(address(pilot_fd,&r)));}
static int pilot_quiet(void *v,FFToken t){(void)v;return pilot_epoch()&&t.serial==pilot_token.serial&&t.native==pilot_token.native&&t.shell==pilot_token.shell&&!pilot_armed;}
static int pilot_del(uint32_t ip,uint32_t mask){TestAddrReq r={0};return pilot_epoch()&&pilot_alias(ip,mask)&&!address(pilot_fd,&r)&&!sceNetSyscallIoctl(pilot_fd,DEL_ADDR,&r)&&no_address(address(pilot_fd,&r));}
static int pilot_add(uint32_t ip,uint32_t mask,uint32_t brd){TestAddrReq r={0};TestAlias a={0};memcpy(a.name,"other0",7);set_sin(&a.addr,ip,0);set_sin(&a.mask,mask,0);set_sin(&a.brd,brd,0);return pilot_epoch()&&no_address(address(pilot_fd,&r))&&!sceNetSyscallIoctl(pilot_fd,ADD_ADDR,&a)&&pilot_alias(ip,mask);}
static int m78_cmd(unsigned op,unsigned lane){pilot_msg.op=op;pilot_msg.peer=lane;memset(pilot_msg.key,0,32);if(op==P69_TAKE||op==P71_ACK||op==P69_PUT){if(lane>=multi_plan.plan.network.count)return EINVAL;memcpy(pilot_msg.key,multi_plan.peers[lane].key,32);}if(op!=P69_START&&op!=P69_PUT)pilot_msg.len=0;return pilot_call?pilot_call(&pilot_msg,sizeof pilot_msg):EACCES;}
static int m78_wait(unsigned op,unsigned lane){int rc=EAGAIN;uint64_t start=sceKernelGetSystemTimeWide();for(unsigned i=0;i<1000&&pilot_epoch()&&sceKernelGetSystemTimeWide()-start<5000000ull;i++){rc=m78_cmd(op,lane);if(rc!=EAGAIN)break;sceKernelDelayThread(3000u+(i%5u)*1700u);}return rc;}
enum { M78_TEST_ROUNDS=4,M78_TEST_SIZE=197 };
typedef struct {int fd;unsigned sent,received;uint64_t due,timeout;} M78Fixture;
static M78Fixture multi_fixture[ME_N];
static int direct_switched;
int vt_fp_direct_phase(void){return 0;}
void vt_fp_direct_switch(void){direct_switched=1;record(pilot_log,"direct_fixture_switch",1);}
void vt_fp_direct_report(unsigned lane,unsigned metric,unsigned count){record(pilot_log,"direct_path_count",((lane+1)<<24)|(metric<<16)|(count&65535));}
static int sl_report_route(unsigned op){
 static P69Message m;memset(&m,0,sizeof m);m.op=op;m.epoch=pilot_token.native;m.shell=(uint32_t)pilot_token.shell;m.session=(uint32_t)pilot_token.serial;
 if(op==P96_ROUTE_BEGIN){m=pilot_msg;m.op=op;m.peer=(pilot_wifi<<16)|pilot_idx;}
 for(unsigned n=0;n<20;n++){int rc=pilot_call(&m,sizeof m);if(!rc)return 1;if(rc!=EAGAIN)return 0;sceKernelDelayThread(3000);}return 0;
}
static int sl_mark_parked(void){
 P69Message m={.op=P97_MARK_PARKED,.epoch=supervisor.native_epoch,.session=supervisor.session,.shell=(unsigned)supervisor.shell_epoch,.peer=(pilot_wifi<<16)|pilot_idx};
 for(unsigned i=0;i<20;i++){int rc=pilot_call(&m,sizeof m);if(rc!=EAGAIN)return rc==0;sceKernelDelayThread(3000);}return 0;
}
int vt_fp_multi_start(const uint8_t *wire,unsigned len){
 if(pilot_attempted||!wire||len>sizeof pilot_msg.ip||pilot_fd<0||!pilot_epoch()||!pilot_call||!m78_decode(&multi_plan,wire,len))return -1;
 const NPPlan *q=&multi_plan.plan.network;direct_switched=0;pilot_attempted=1;pilot_token=(FFToken){supervisor.native_epoch,supervisor.shell_epoch,supervisor.session};for(unsigned i=0;i<ME_N;i++)multi_fixture[i].fd=-1;
 pilot_msg=(P69Message){.op=P69_START,.epoch=pilot_token.native,.shell=(uint32_t)pilot_token.shell,.session=(uint32_t)pilot_token.serial,.own=q->own,.len=len};memcpy(pilot_msg.nonce,q->nonce,16);memcpy(pilot_msg.ip,wire,len);
 if(!pilot_alias(LOCAL_IP,TEST_MASK)||!sl_report_route(P96_ROUTE_BEGIN))return -1;
 pilot_changed=1;if(!pilot_del(LOCAL_IP,TEST_MASK))return -1;
 FRPlan p={.token=pilot_token,.own=q->own,.control=q->control,.relays=multi_plan.plan.relays,.count=q->count,.wifi=pilot_wifi,.virt=pilot_idx};for(unsigned i=0;i<q->count;i++)p.peers[i]=q->peers[i].ip;FRProof proof={NULL,pilot_owner,pilot_alias_proof,pilot_quiet};
 int rc=fr_capture(&pilot_route,&p,&proof);record(pilot_log,"pilot_route_capture_rc",rc);if(rc)return -1;
 if(!pilot_add(q->own,UINT32_MAX,UINT32_MAX))return -1;
 rc=fr_install(&pilot_route,p.token);record(pilot_log,"pilot_route_install_rc",rc);if(rc||fr_live(&pilot_route,p.token))return -1;
 if(!sl_report_route(P96_ROUTE_COMMIT))return -1;
 rc=m78_wait(P69_START,0);record(pilot_log,"pilot_start_rc",rc);if(rc)return -1;pilot_armed=1;
 int ready=0;for(unsigned i=0;i<100&&pilot_epoch();i++){if(!m78_cmd(P69_STATUS,0)&&pilot_msg.len==2){ready=1;break;}sceKernelDelayThread(100000);}if(!ready)return -1;
 record(pilot_log,"multi_route_count",q->count);return 0;
}
int vt_fp_multi_tick(void){return pilot_armed&&pilot_epoch()?0:-1;}
int vt_fp_multi_take(unsigned lane,uint8_t *out,unsigned cap){if(!pilot_armed||!pilot_epoch()||!out||cap<1280)return -1;int rc=m78_cmd(P69_TAKE,lane);if(rc==EAGAIN)return 0;if(rc||!m78_packet(&multi_plan,lane,pilot_msg.ip,pilot_msg.len,0)){record(pilot_log,"multi_take_error",rc);return -1;}memcpy(out,pilot_msg.ip,pilot_msg.len);return (int)pilot_msg.len;}
int vt_fp_multi_ack(unsigned lane){if(!pilot_armed||!pilot_epoch())return -1;int rc=m78_cmd(P71_ACK,lane);return rc==EAGAIN?1:rc?-1:0;}
int vt_fp_multi_put(unsigned lane,const uint8_t *in,unsigned n){if(!pilot_armed||!pilot_epoch())return -1;if(!m78_packet(&multi_plan,lane,in,n,1))return 2;memcpy(pilot_msg.ip,in,n);pilot_msg.len=n;int rc=m78_cmd(P69_PUT,lane);return rc==EAGAIN?1:rc==EACCES?2:rc?-1:0;}
void vt_fp_multi_error(unsigned code){record(pilot_log,"multi_transport_error",code);}
void vt_fp_multi_stage(unsigned code){record(pilot_log,"multi_transport_stage",code);}
static unsigned p90_retire_pending;
static void m90_pending(void);
int vt_fp_multi_finish(int expected){
 (void)expected;if(!pilot_attempted)return -1;
 if(!pilot_epoch())return -1; /* sleep: outer supervisor obtains proof */
 m90_pending();
 if(!pilot_armed){resume_abort=1;return -1;} /* partial setup not proved */
 (void)m78_wait(P69_STOP,0);
 for(unsigned i=0;i<100&&pilot_epoch();i++){
  if(!m78_cmd(P69_STATUS,0)&&pilot_msg.len==5){pilot_armed=0;p90_retire_pending=1;record(pilot_log,"retire_terminal_state",5);return -1;}
  sceKernelDelayThread(100000);
 }
 if(pilot_epoch())resume_abort=1;
 return -1;
}

#define VT_MANAGED86 1
#define VT_MANAGED87 1
#define VT_MANAGED89 1
#include "../../release-service/managed89-recovery.h"
#include "../../release-service/recover-route.h"
#include "../../release-service/managed87-retry.h"
#include "../../release-service/managed83-vita.h"
static int m86_heartbeat(void){P69Message m={.op=P86_HEARTBEAT,.epoch=supervisor.native_epoch,.shell=(uint32_t)supervisor.shell_epoch,.session=supervisor.session};if(!pilot_call)return 0;for(unsigned i=0;i<20;i++){int rc=pilot_call(&m,sizeof m);if(!rc)return 1;if(rc!=EAGAIN){record(pilot_log,"managed_heartbeat_rc",rc);return 0;}sceKernelDelayThread(3000);}record(pilot_log,"managed_heartbeat_busy",1);return 0;}
extern int vt_host_route_read_default(HRVita *,Detail *);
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
#include "../../release-service/managed90-lifecycle.h"
#include "../../release-service/managed91-policy.h"
#include "managed91-wake.h"
static SceUID m90_main_tid;
void vt90_checkpoint(void){
 if(sceKernelGetThreadId()!=m90_main_tid||!peer_active||!m90_same_epoch())return;
 (void)m83_service_beat();m83_update(0);
}
static int m86_rearm(void){if(!pilot_clean_retired||pilot_attempted||pilot_armed||pilot_changed||resume_abort||pilot_route.state!=FR_PARKED||supervisor.session==UINT32_MAX||!nap.event||nap.event()!=(int)supervisor.native_epoch||vtWakeGate()!=supervisor.shell_epoch||!pilot_alias(LOCAL_IP,TEST_MASK))return 0;unsigned routes=1;for(unsigned i=0;i<pilot_route.plan.count;i++)if(vt_host_route_peer_fallback(&pilot_route.routes[i]))routes=0;if(m87_decide(m83.wanted,pilot_clean_retired,routes,pilot_alias(LOCAL_IP,TEST_MASK),nap.event&&nap.event()==(int)supervisor.native_epoch&&vtWakeGate()==supervisor.shell_epoch,peer_transport_retired)==M87_BLOCK)return 0;P69Message m=pilot_msg;m.op=P86_REARM;m.len=0;for(unsigned i=0;i<100;i++){int rc=pilot_call(&m,sizeof m);if(!rc){supervisor.session++;memset(&pilot_route,0,sizeof pilot_route);pilot_pass=0;pilot_clean_retired=0;record(pilot_log,"managed_rearm_serial",supervisor.session);return 1;}if(rc!=EAGAIN)return 0;sceKernelDelayThread(3000);}return 0;}

