/* BG78 user-side adapter. The caller has the authenticated current map,
 * and all chosen transports. This is a bounded two-Mac test fixture;
 * actual plan/mailbox support one to five peers. */
#include "pilot70-wire.h"
#include "multi78-wire.h"
#include "../native-sleep-isolated/forward-route.h"
#include "../4b31a/mask-read.h"
#include <errno.h>
static Multi78Plan multi_plan;
static FreshRoute pilot_route;
static P69Message pilot_msg;
static SceUID pilot_log=-1;
static int pilot_n,pilot_fd=-1,pilot_changed,pilot_armed,pilot_attempted,pilot_pass;
static unsigned pilot_idx,pilot_wifi,pilot_passes;
static FFToken pilot_token;
extern int (*pilot_call)(void *,unsigned);
static int pilot_epoch(void){return vt_fresh_peer_live()&&nap.event&&nap.event()==(int)supervisor.native_epoch&&vtWakeGate()==supervisor.shell_epoch&&supervisor.session==pilot_passes+1;}
static int pilot_alias(uint32_t ip,uint32_t mask){TestAddrReq r={0};if(address(pilot_fd,&r)||r.addr.len!=16||r.addr.family!=2||r.addr.addr!=__builtin_bswap32(ip))return 0;IfReq f={0};memcpy(f.name,"other0",7);uint32_t actual=0;return !sceNetSyscallIoctl(pilot_fd,0xc0206925u,&f)&&mask_read(f.u.bytes,16,&actual)&&actual==mask;}
static int pilot_owner(void *v,const FRPlan *p){(void)v;const NPPlan *q=&multi_plan.plan.network;
 if(!pilot_epoch()||p->virt!=pilot_idx||p->wifi!=pilot_wifi||p->token.serial!=pilot_token.serial||p->token.native!=pilot_token.native||p->token.shell!=pilot_token.shell||p->count!=q->count||p->own!=q->own||p->control!=q->control||memcmp(&p->relays,&multi_plan.plan.relays,sizeof p->relays))return 0;
 for(unsigned i=0;i<q->count;i++)if(p->peers[i]!=q->peers[i].ip)return 0;
 int a=fetch(pilot_log,&post,"pilot_list","pilot_canary"),b=fetch(pilot_log,&repeat,"pilot_repeat","pilot_repeat_canary");uint32_t wf=0,of=0;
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
static uint8_t multi_body[M78_TEST_SIZE],multi_reply[M78_TEST_SIZE+1];
static void fixture_fill(unsigned lane,unsigned seq){for(unsigned i=0;i<M78_TEST_SIZE;i++)multi_body[i]=(uint8_t)(pilot_msg.nonce[i%16]^(lane*37u)^(seq+1)^(i*17u));}
int vt_fp_multi_start(const uint8_t *wire,unsigned len){
 if(pilot_attempted||!wire||len>sizeof pilot_msg.ip||pilot_fd<0||!pilot_epoch()||!pilot_call||!m78_decode(&multi_plan,wire,len))return -1;
 const NPPlan *q=&multi_plan.plan.network;pilot_attempted=1;pilot_token=(FFToken){supervisor.native_epoch,supervisor.shell_epoch,supervisor.session};for(unsigned i=0;i<ME_N;i++)multi_fixture[i].fd=-1;
 pilot_msg=(P69Message){.op=P69_START,.epoch=pilot_token.native,.shell=(uint32_t)pilot_token.shell,.session=(uint32_t)pilot_token.serial,.own=q->own,.len=len};memcpy(pilot_msg.nonce,q->nonce,16);memcpy(pilot_msg.ip,wire,len);
 if(!pilot_alias(LOCAL_IP,TEST_MASK))return -1;
 pilot_changed=1;if(!pilot_del(LOCAL_IP,TEST_MASK))return -1;
 FRPlan p={.token=pilot_token,.own=q->own,.control=q->control,.relays=multi_plan.plan.relays,.count=q->count,.wifi=pilot_wifi,.virt=pilot_idx};for(unsigned i=0;i<q->count;i++)p.peers[i]=q->peers[i].ip;FRProof proof={NULL,pilot_owner,pilot_alias_proof,pilot_quiet};
 int rc=fr_capture(&pilot_route,&p,&proof);record(pilot_log,"pilot_route_capture_rc",rc);if(rc)return -1;
 if(!pilot_add(q->own,UINT32_MAX,UINT32_MAX))return -1;
 rc=fr_install(&pilot_route,p.token);record(pilot_log,"pilot_route_install_rc",rc);if(rc||fr_live(&pilot_route,p.token))return -1;
 rc=m78_wait(P69_START,0);record(pilot_log,"pilot_start_rc",rc);if(rc)return -1;pilot_armed=1;
 int ready=0;for(unsigned i=0;i<100&&pilot_epoch();i++){if(!m78_cmd(P69_STATUS,0)&&pilot_msg.len==2){ready=1;break;}sceKernelDelayThread(100000);}if(!ready)return -1;
 for(unsigned i=0;i<q->count;i++){M78Fixture *f=&multi_fixture[i];f->fd=sceNetSyscallSocket("vt78_udp",2,SCE_NET_SOCK_DGRAM,0);if(f->fd<0)return -1;TestSin a;set_sin(&a,q->own,48251+i);if(sceNetSyscallBind(f->fd,&a,sizeof a))return -1;f->sent=f->received=0;f->due=sceKernelGetSystemTimeWide();f->timeout=0;}
 record(pilot_log,"multi_route_count",q->count);return 0;
}
int vt_fp_multi_tick(void){if(!pilot_armed||!pilot_epoch())return -1;uint64_t now=sceKernelGetSystemTimeWide();unsigned done=0;
 for(unsigned i=0;i<multi_plan.plan.network.count;i++){M78Fixture *f=&multi_fixture[i];if(f->fd<0)return -1;if(f->received==M78_TEST_ROUNDS){done+=now>=f->due;continue;}
  if(f->sent==f->received){if(now<f->due)continue;fixture_fill(i,f->sent);TestSin b;set_sin(&b,multi_plan.peers[i].ip,48252);SceNetIovec v={multi_body,sizeof multi_body};SceNetMsghdr h={0};h.msg_name=&b;h.msg_namelen=sizeof b;h.msg_iov=&v;h.msg_iovlen=1;int n=sceNetSyscallSendmsg(f->fd,&h,SCE_NET_MSG_DONTWAIT);if(n==-35)continue;if(n!=sizeof multi_body)return -1;f->sent++;f->timeout=now+15000000ull;record(pilot_log,"multi_socket_sent",(i+1)*256+f->sent);continue;}
  TestSin src={0};SceNetIovec v={multi_reply,sizeof multi_reply};SceNetMsghdr h={0};h.msg_name=&src;h.msg_namelen=sizeof src;h.msg_iov=&v;h.msg_iovlen=1;int n=sceNetSyscallRecvmsg(f->fd,&h,SCE_NET_MSG_DONTWAIT);if(n==-35||!n){if(now>=f->timeout)return -1;continue;}
  fixture_fill(i,f->received);if(n!=sizeof multi_body||src.family!=2||src.addr!=__builtin_bswap32(multi_plan.peers[i].ip)||src.port!=__builtin_bswap16(48252)||memcmp(multi_reply,multi_body,sizeof multi_body))return -1;f->received++;record(pilot_log,"multi_socket_received",(i+1)*256+f->received);f->due=now+500000ull;
 }return done==multi_plan.plan.network.count?1:0;
}
int vt_fp_multi_take(unsigned lane,uint8_t *out,unsigned cap){if(!pilot_armed||!pilot_epoch()||!out||cap<1280)return -1;int rc=m78_cmd(P69_TAKE,lane);if(rc==EAGAIN)return 0;if(rc||!m78_packet(&multi_plan,lane,pilot_msg.ip,pilot_msg.len,0)){record(pilot_log,"multi_take_error",rc);return -1;}memcpy(out,pilot_msg.ip,pilot_msg.len);return (int)pilot_msg.len;}
int vt_fp_multi_ack(unsigned lane){if(!pilot_armed||!pilot_epoch())return -1;int rc=m78_cmd(P71_ACK,lane);return rc==EAGAIN?1:rc?-1:0;}
int vt_fp_multi_put(unsigned lane,const uint8_t *in,unsigned n){if(!pilot_armed||!pilot_epoch())return -1;if(!m78_packet(&multi_plan,lane,in,n,1))return 2;memcpy(pilot_msg.ip,in,n);pilot_msg.len=n;int rc=m78_cmd(P69_PUT,lane);return rc==EAGAIN?1:rc==EACCES?2:rc?-1:0;}
void vt_fp_multi_error(unsigned code){record(pilot_log,"multi_transport_error",code);}
void vt_fp_multi_stage(unsigned code){record(pilot_log,"multi_transport_stage",code);}
int vt_fp_multi_finish(int expected){if(!pilot_attempted)return -1;int received=expected,terminal=!pilot_armed;
 for(unsigned i=0;i<multi_plan.plan.network.count;i++){M78Fixture *f=&multi_fixture[i];if(f->sent!=M78_TEST_ROUNDS||f->received!=M78_TEST_ROUNDS)received=0;if(f->fd>=0){if(!pilot_epoch()||sceNetSyscallClose(f->fd))received=0;f->fd=-1;}}
 if(pilot_armed&&pilot_epoch()){(void)m78_wait(P69_STOP,0);for(unsigned i=0;i<100&&pilot_epoch();i++){if(!m78_cmd(P69_STATUS,0)&&(pilot_msg.len==5||pilot_msg.len==4)){terminal=1;break;}sceKernelDelayThread(100000);}if(terminal)pilot_armed=0;}
 int clean=pilot_epoch()&&terminal;if(clean&&pilot_route.state==FR_LIVE)clean=!fr_park(&pilot_route,pilot_route.plan.token);if(clean&&pilot_route.state==FR_QUARANTINED)clean=0;
 if(clean&&pilot_changed){TestAddrReq a={0};if(pilot_alias(pilot_msg.own,UINT32_MAX))clean=pilot_del(pilot_msg.own,UINT32_MAX);else if(!no_address(address(pilot_fd,&a))&&!pilot_alias(LOCAL_IP,TEST_MASK))clean=0;if(clean&&!pilot_alias(LOCAL_IP,TEST_MASK))clean=pilot_add(LOCAL_IP,TEST_MASK,TEST_NET+3);}
 record(pilot_log,"pilot_routes_restored",clean);pilot_pass=expected&&received&&terminal&&pilot_msg.len==5&&clean;if(!clean)resume_abort=1;record(pilot_log,"pilot_system_pass",pilot_pass);if(pilot_pass){pilot_passes++;pilot_attempted=pilot_changed=0;record(pilot_log,"pilot_session_pass",pilot_passes);}return pilot_pass?0:-1;
}
