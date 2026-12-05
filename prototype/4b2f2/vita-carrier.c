/* Compile-only Vita user-mode UDP adapter for the isolated LAN diagnostic. */
#include "vita-carrier.h"
#include <psp2/kernel/threadmgr.h>
#include <psp2/net/net.h>
#include <psp2/net/net_syscalls.h>
typedef struct {uint8_t len,family;uint16_t port;uint32_t addr;uint16_t vport;uint8_t zero[6];} OuterSin;
typedef struct {char name[16];union{OuterSin addr;uint16_t flags;uint8_t bytes[16];}u;} OuterReq;
typedef char sizes[(sizeof(OuterSin)==16&&sizeof(OuterReq)==32)?1:-1];
static void sin_set(OuterSin *s,uint32_t ip,unsigned port){memset(s,0,sizeof *s);s->len=16;s->family=2;s->addr=__builtin_bswap32(ip);s->port=__builtin_bswap16((uint16_t)port);}
static int sin_match(const OuterSin *s,uint32_t ip,unsigned port){return s->len==16&&s->family==2&&s->addr==__builtin_bswap32(ip)&&s->port==__builtin_bswap16((uint16_t)port);}
static int address_guard(int s,const OuterSpec *o){
 OuterReq r={0};memcpy(r.name,"wlan0",6);
 if(sceNetSyscallIoctl(s,0xc0206911u,&r)!=0||(r.u.flags&0x41)!=0x41)return 0;
 memset(&r,0,sizeof r);memcpy(r.name,"wlan0",6);
 return sceNetSyscallIoctl(s,0xc0206921u,&r)==0&&r.u.addr.len==16&&r.u.addr.family==2&&r.u.addr.addr==__builtin_bswap32(o->local);
}
static int route_guard(Carrier *c){
 if(!address_guard(c->socket,&c->spec))return 0;
 int s=sceNetSyscallSocket("vt30_outer_route",17,SCE_NET_SOCK_RAW,0);if(s<0)return 0;
 uint8_t req[RH+32] __attribute__((aligned(4))),reply[RCAP] __attribute__((aligned(4)));uint32_t seq=++c->query_seq;
 unsigned len=request(req,1,seq);w32(req+RH+4,c->spec.peer);
 SceNetIovec iov={req,len};SceNetMsghdr m={0};m.msg_iov=&iov;m.msg_iovlen=1;
 int rc=sceNetSyscallSendmsg(s,&m,SCE_NET_MSG_DONTWAIT),ok=0;
 if(rc==(int)len)for(unsigned i=0;i<40;i++){
  memset(reply,0,sizeof reply);memset(&m,0,sizeof m);iov.iov_base=reply;iov.iov_len=sizeof reply;m.msg_iov=&iov;m.msg_iovlen=1;
  rc=sceNetSyscallRecvmsg(s,&m,SCE_NET_MSG_DONTWAIT);if(rc==0||rc==-35){sceKernelDelayThread(1000);continue;}if(rc<0||rc>(int)sizeof reply)break;
  Detail d={0};int p=detail_parse(reply,rc,seq,"wlan0",&d);if(!p)continue;ok=p==1&&outer_route(&c->spec,&d);break;
 }
 sceNetSyscallClose(s);return ok;
}
static int endpoints(Carrier *c){
 OuterSin a={0},b={0};unsigned n=sizeof a,m=sizeof b;
 return sceNetSyscallGetsockname(c->socket,&a,&n)==0&&n==sizeof a&&sin_match(&a,c->spec.local,c->spec.local_port)&&sceNetSyscallGetpeername(c->socket,&b,&m)==0&&m==sizeof b&&sin_match(&b,c->spec.peer,c->spec.peer_port);
}
void carrier_close(Carrier *c){if(c&&c->active){sceNetSyscallClose(c->socket);c->active=0;c->socket=-1;memset(c->wire,0,sizeof c->wire);}}
static int fault(Carrier *c){if(c){c->fault=1;carrier_close(c);}return MB_IO;}
int carrier_open(Carrier *c,const OuterSpec *s){
 if(!c||c->active||c->fault||!outer_spec(s))return MB_INVALID;
 c->spec=*s;c->query_seq=0x56543080;
 c->socket=sceNetSyscallSocket("vt30_outer_udp",2,SCE_NET_SOCK_DGRAM,0);if(c->socket<0)return fault(c);
 c->active=1;if(!route_guard(c))return fault(c);
 OuterSin a,b;sin_set(&a,s->local,s->local_port);sin_set(&b,s->peer,s->peer_port);
 if(sceNetSyscallBind(c->socket,&a,sizeof a)!=0||sceNetSyscallConnect(c->socket,&b,sizeof b)!=0||!endpoints(c)||!route_guard(c))return fault(c);
 return MB_OK;
}
int carrier_send(Carrier *c,const uint8_t *p,size_t n){
 if(!c||!c->active||c->fault||!p||n<32||n>MB_PAYLOAD)return MB_INVALID;
 c->raw_rc=0;c->stage=C_ENDPOINT;if(!endpoints(c))return fault(c);
 c->stage=C_ROUTE;if(!route_guard(c))return fault(c);
 SceNetIovec iov={(void *)p,n};SceNetMsghdr m={0};m.msg_iov=&iov;m.msg_iovlen=1;
 int rc=sceNetSyscallSendmsg(c->socket,&m,SCE_NET_MSG_DONTWAIT);c->raw_rc=rc;c->stage=C_SYSCALL;
 if(rc!=(int)n)return fault(c); /* never retry ambiguous send */
 c->stage=C_OK;return MB_OK;
}
int carrier_receive(Carrier *c,uint8_t *p,size_t cap,size_t *n){
 if(!n)return MB_INVALID;
 *n=0;if(!c||!c->active||c->fault||!p||cap<MB_PAYLOAD)return MB_INVALID;
 OuterSin a={0};SceNetIovec iov={c->wire,sizeof c->wire};SceNetMsghdr m={0};m.msg_name=&a;m.msg_namelen=sizeof a;m.msg_iov=&iov;m.msg_iovlen=1;
 int rc=sceNetSyscallRecvmsg(c->socket,&m,SCE_NET_MSG_DONTWAIT);c->raw_rc=rc;c->stage=C_SYSCALL;
 if(rc==-35)return MB_PENDING;
 if(rc<0)return fault(c);
 c->stage=C_LENGTH;if(rc<32||rc>(int)MB_PAYLOAD)return fault(c);
 c->stage=C_SENDER;if(m.msg_namelen!=sizeof a||!sin_match(&a,c->spec.peer,c->spec.peer_port))return fault(c);
 c->stage=C_ENDPOINT;if(!endpoints(c))return fault(c);
 c->stage=C_ROUTE;if(!route_guard(c))return fault(c);
 memcpy(p,c->wire,(size_t)rc);*n=(size_t)rc;memset(c->wire,0,sizeof c->wire);c->stage=C_OK;return MB_OK;
}
