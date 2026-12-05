/* Included after BG68's route/identity functions. This first pilot has
 * no sleep while forwarding is live; abort rather than mutate on wake. */
#include "pilot69-wire.h"
#include "forward-route.h"
#include "../4b31a/mask-read.h"
#include <errno.h>
static FreshRoute pilot_route;
static P69Message pilot_msg;
static SceUID pilot_log=-1;
static int pilot_n,pilot_fd=-1,pilot_udp=-1,pilot_changed,pilot_armed,pilot_attempted,pilot_pass;
static unsigned pilot_idx,pilot_wifi;
extern int (*pilot_call)(void *,unsigned);
static int pilot_epoch(void){return vt_fresh_peer_live()&&nap.event&&nap.event()==0&&vtWakeGate()==0;}
static int pilot_alias(uint32_t ip,uint32_t mask){
 TestAddrReq r={0};if(address(pilot_fd,&r)||r.addr.len!=16||r.addr.family!=2||r.addr.addr!=__builtin_bswap32(ip))return 0;
 IfReq f={0};memcpy(f.name,"other0",7);uint32_t actual=0;return !sceNetSyscallIoctl(pilot_fd,0xc0206925u,&f)&&mask_read(f.u.bytes,16,&actual)&&actual==mask;
}
static int pilot_owner(void *v,const FRPlan *p){(void)v;
 if(!pilot_epoch()||p->virt!=pilot_idx||p->wifi!=pilot_wifi||p->token.serial!=1||p->token.native||p->token.shell||p->count!=1||p->own!=pilot_msg.own||p->peers[0]!=pilot_msg.peer)return 0;
 int a=fetch(pilot_log,&post,"pilot_list","pilot_canary"),b=fetch(pilot_log,&repeat,"pilot_repeat","pilot_repeat_canary");uint32_t wf=0,of=0;
 return wake_final_index(&base,pilot_n,&post,a,&repeat,b,local_mac)==pilot_idx&&!query(pilot_fd,"wlan0",FLAGS,&wf)&&(wf&0x41)==0x41&&!query(pilot_fd,"other0",FLAGS,&of)&&(of&0x441)==0x41&&pilot_epoch();
}
static int pilot_alias_proof(void *v,const FRPlan *p,int present){(void)v;TestAddrReq r={0};return pilot_epoch()&&(present?pilot_alias(p->own,UINT32_MAX):no_address(address(pilot_fd,&r)));}
static int pilot_quiet(void *v,FFToken t){(void)v;return pilot_epoch()&&t.serial==1&&!pilot_armed;}
static int pilot_cmd(unsigned op){pilot_msg.op=op;if(op!=P69_PUT)pilot_msg.len=0;return pilot_call?pilot_call(&pilot_msg,sizeof pilot_msg):EACCES;}
static int pilot_cmd_wait(unsigned op){int rc=EAGAIN;for(unsigned i=0;i<100&&pilot_epoch();i++){rc=pilot_cmd(op);if(rc!=EAGAIN)break;sceKernelDelayThread(10000);}return rc;}
static int pilot_del(uint32_t ip,uint32_t mask){TestAddrReq r={0};return pilot_epoch()&&pilot_alias(ip,mask)&&!address(pilot_fd,&r)&&!sceNetSyscallIoctl(pilot_fd,DEL_ADDR,&r)&&no_address(address(pilot_fd,&r));}
static int pilot_add(uint32_t ip,uint32_t mask,uint32_t brd){TestAddrReq r={0};TestAlias a={0};memcpy(a.name,"other0",7);set_sin(&a.addr,ip,0);set_sin(&a.mask,mask,0);set_sin(&a.brd,brd,0);return pilot_epoch()&&no_address(address(pilot_fd,&r))&&!sceNetSyscallIoctl(pilot_fd,ADD_ADDR,&a)&&pilot_alias(ip,mask);}
int vt_fp_start(uint32_t own,uint32_t peer,uint32_t control,uint32_t relay,const uint8_t *nonce){
 if(pilot_attempted||!nonce||pilot_fd<0||!pilot_epoch()||!pilot_call)return -1;
 pilot_attempted=1;pilot_msg=(P69Message){.op=P69_START,.own=own,.peer=peer};memcpy(pilot_msg.nonce,nonce,P69_BODY);
 if(!p69_start_valid(&pilot_msg)||!pilot_alias(LOCAL_IP,TEST_MASK))return -1;
 pilot_changed=1;if(!pilot_del(LOCAL_IP,TEST_MASK))return -1;
 FRPlan p={.token={0,0,1},.own=own,.control=control,.peers={peer},.relays={.count=1,.ip={relay}},.count=1,.wifi=pilot_wifi,.virt=pilot_idx};FRProof proof={NULL,pilot_owner,pilot_alias_proof,pilot_quiet};
 int rc=fr_capture(&pilot_route,&p,&proof);record(pilot_log,"pilot_route_capture_rc",rc);if(rc)return -1;
 if(!pilot_add(own,UINT32_MAX,UINT32_MAX))return -1;
 rc=fr_install(&pilot_route,p.token);record(pilot_log,"pilot_route_install_rc",rc);if(rc||fr_live(&pilot_route,p.token))return -1;
 rc=pilot_cmd_wait(P69_START);record(pilot_log,"pilot_start_rc",rc);if(rc)return -1;pilot_armed=1;
 int ready=0;for(unsigned i=0;i<100&&pilot_epoch();i++){if(!pilot_cmd(P69_STATUS)&&pilot_msg.len==2){ready=1;break;}sceKernelDelayThread(100000);}if(!ready)return -1;
 pilot_udp=sceNetSyscallSocket("vt69_udp",2,SCE_NET_SOCK_DGRAM,0);if(pilot_udp<0)return -1;
 TestSin a,b;set_sin(&a,own,P69_LOCAL_PORT);set_sin(&b,peer,P69_PEER_PORT);if(sceNetSyscallBind(pilot_udp,&a,sizeof a))return -1;
 SceNetIovec v={pilot_msg.nonce,P69_BODY};SceNetMsghdr h={0};h.msg_name=&b;h.msg_namelen=sizeof b;h.msg_iov=&v;h.msg_iovlen=1;
 rc=sceNetSyscallSendmsg(pilot_udp,&h,SCE_NET_MSG_DONTWAIT);record(pilot_log,"pilot_socket_sent",rc==P69_BODY);return rc==P69_BODY?0:-1;
}
int vt_fp_take(uint8_t *out,unsigned cap){if(!pilot_armed||!pilot_epoch()||!out||cap<P69_LEN)return -1;int rc=pilot_cmd(P69_TAKE);if(rc==EAGAIN)return 1;if(rc||!p69_ip(pilot_msg.ip,pilot_msg.len,&pilot_msg,0))return -1;memcpy(out,pilot_msg.ip,P69_LEN);return 0;}
int vt_fp_put(const uint8_t *in,unsigned n){if(!pilot_armed||!pilot_epoch()||!p69_ip(in,n,&pilot_msg,1))return -1;memcpy(pilot_msg.ip,in,n);pilot_msg.len=n;return pilot_cmd_wait(P69_PUT)?-1:0;}
int vt_fp_finish(int expected){
 if(!pilot_attempted)return -1;
 int received=0,terminal=!pilot_armed;
 if(pilot_epoch()&&pilot_udp>=0){
  for(unsigned i=0;expected&&i<100&&pilot_epoch();i++){uint8_t body[P69_BODY+1]={0};TestSin src={0};SceNetIovec v={body,sizeof body};SceNetMsghdr h={0};h.msg_name=&src;h.msg_namelen=sizeof src;h.msg_iov=&v;h.msg_iovlen=1;int n=sceNetSyscallRecvmsg(pilot_udp,&h,SCE_NET_MSG_DONTWAIT);if(n==-35||n==0){sceKernelDelayThread(50000);continue;}received=n==P69_BODY&&src.family==2&&src.addr==__builtin_bswap32(pilot_msg.peer)&&src.port==__builtin_bswap16(P69_PEER_PORT)&&!memcmp(body,pilot_msg.nonce,P69_BODY);break;}
  if(sceNetSyscallClose(pilot_udp))received=0;
  pilot_udp=-1;
 }
 if(pilot_armed&&pilot_epoch()){
  (void)pilot_cmd_wait(P69_STOP);for(unsigned i=0;i<100&&pilot_epoch();i++){if(!pilot_cmd(P69_STATUS)&&(pilot_msg.len==5||pilot_msg.len==4)){terminal=1;break;}sceKernelDelayThread(100000);}if(terminal)pilot_armed=0;
 }
 int clean=pilot_epoch()&&terminal;
 if(clean&&pilot_route.state==FR_LIVE)clean=!fr_park(&pilot_route,pilot_route.plan.token);
 if(clean&&pilot_route.state==FR_QUARANTINED)clean=0;
 if(clean&&pilot_changed){TestAddrReq a={0};if(pilot_alias(pilot_msg.own,UINT32_MAX))clean=pilot_del(pilot_msg.own,UINT32_MAX);else if(!no_address(address(pilot_fd,&a))&&!pilot_alias(LOCAL_IP,TEST_MASK))clean=0;if(clean&&!pilot_alias(LOCAL_IP,TEST_MASK))clean=pilot_add(LOCAL_IP,TEST_MASK,TEST_NET+3);}
 record(pilot_log,"pilot_socket_received",received);record(pilot_log,"pilot_routes_restored",clean);pilot_pass=expected&&received&&terminal&&pilot_msg.len==5&&clean;
 if(!clean)resume_abort=1;
 record(pilot_log,"pilot_system_pass",pilot_pass);return pilot_pass?0:-1;
}
