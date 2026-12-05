#include "dynamic_alias.h"
#include "../4b31a/mask-read.h"
#include <psp2/net/net.h>
#include <psp2/net/net_syscalls.h>
#include <errno.h>
enum { FLAGS=0xc0206911u,UP=0x80206910u,ADDR=0xc0206921u,MASK=0xc0206925u,ADD=0x8040691au,DEL=0x80206919u };
typedef struct {uint8_t len,family;uint16_t port;uint32_t addr;uint8_t zero[8];} Sin;
typedef struct {char name[16];Sin addr,brd,mask;} Add;
typedef struct {char name[16];union {Sin addr;uint16_t flags;uint8_t bytes[16];} u;} Req;
_Static_assert(sizeof(Sin)==16&&sizeof(Add)==64&&sizeof(Req)==32,"Vita alias ABI");
static const uint8_t mac[6]={2,0x56,0x54,0x30,1,1};
static void sin_init(Sin *s,uint32_t ip){memset(s,0,sizeof *s);s->len=16;s->family=2;s->addr=__builtin_bswap32(ip);}
static void req(Req *r,const char *name){memset(r,0,sizeof *r);memcpy(r->name,name,strlen(name));}
static int flags(DAVita *a,const char *name,uint32_t *fl){Req r;req(&r,name);int rc=sceNetSyscallIoctl(a->fd,FLAGS,&r);if(!rc)*fl=r.u.flags;return rc;}
static int fetch(Buffer *b){prepare(b);int n=sceNetSyscallGetIfList(b->data,COUNT);return unique_indices(b,n)?n:-1;}
static int owner(DAVita *a,int quiet){return a&&a->owner&&a->owner(a->ctx,a->route.spec.owner,quiet)==1;}
static unsigned fresh(DAVita *a,int attached){int n=fetch(&a->a),m=fetch(&a->b);if(n<0||m<0)return 0;unsigned vi=attached?final_index(&a->before,a->count,&a->a,n,&a->b,m,mac):own_index(&a->before,a->count,&a->a,n,&a->b,m,mac);uint32_t wf=0;if(!vi||flags(a,"wlan0",&wf)||wf!=a->wifi_flags)return 0;return vi;}
static int address(DAVita *a){Req r;req(&r,"other0");int rc=sceNetSyscallIoctl(a->fd,ADDR,&r);if(rc==-49||rc==-6)return 0;if(rc||r.u.addr.len!=16||r.u.addr.family!=2||__builtin_bswap32(r.u.addr.addr)!=a->route.spec.own)return -1;req(&r,"other0");uint32_t mask=0;rc=sceNetSyscallIoctl(a->fd,MASK,&r);return !rc&&mask_read(r.u.bytes,sizeof r.u.bytes,&mask)&&mask==UINT32_MAX?1:-1;}
static int route_guard(void *v,const HRSpec *s,int quiet){DAVita *a=v;uint32_t fl=0;return owner(a,quiet)&&s==&a->route.spec&&fresh(a,1)==s->virt&&!flags(a,"other0",&fl)&&(fl&0x41)==0x41&&address(a)==1;}
int da_capture(DAVita *a,const HRSpec *s,uint32_t control,uint32_t relay,const Detail *base,int fd,int (*o)(void *,uint64_t,int),void *ctx){
 if(!a||a->phase||!s||s->virt||!dr_tail(s->own)||!dr_tail(s->peer)||s->own==s->peer||!s->owner||!s->wifi||fd<0||!o||!base||!mr_default(base,s->wifi))return EINVAL;
 a->route.spec=*s;a->route.baseline=*base;a->route.control=control;a->route.relay=relay;a->fd=fd;a->owner=o;a->ctx=ctx;
 if(!owner(a,1)||flags(a,"wlan0",&a->wifi_flags)||!(a->wifi_flags&1)||vt_host_route_pre_alias(&a->route))return EACCES;
 for(unsigned i=0;i<8;i++){char name[]="other0";name[5]='0'+i;uint32_t f=0;if(flags(a,name,&f)!=-6)return EACCES;}
 int n=fetch(&a->before),m=fetch(&a->a);if(n<0||m!=n||!stable_names(&a->before,n,&a->a,m)||!preserved_indices(&a->before,n,&a->a,m))return EACCES;
 int w=locate(&a->before,n,"wlan0"),l=locate(&a->before,n,"lo0");if(w<0||l<0||list_index(row(&a->before,w))!=s->wifi)return EACCES;a->count=n;a->phase=DA_CAPTURED;return 0;
}
int da_set_address(DAVita *a){
 if(!a||a->phase!=DA_CAPTURED||!owner(a,1))return EACCES;
 unsigned vi=fresh(a,0);uint32_t fl=0;if(!vi||vi==a->route.spec.wifi||flags(a,"other0",&fl)||(fl&1)||address(a)!=0||vt_host_route_pre_alias(&a->route)||!owner(a,1))return EACCES;
 a->route.spec.virt=vi;a->route.guard=route_guard;a->route.ctx=a;
 Add x={0};memcpy(x.name,"other0",7);sin_init(&x.addr,a->route.spec.own);sin_init(&x.mask,UINT32_MAX);sin_init(&x.brd,a->route.spec.own);
 a->phase=DA_UNCERTAIN;if(sceNetSyscallIoctl(a->fd,ADD,&x)||!owner(a,1)||fresh(a,1)!=vi||address(a)!=1)return EIO;
 Req r;req(&r,"other0");r.u.flags=(uint16_t)(fl|1);uint32_t readback=0;if(sceNetSyscallIoctl(a->fd,UP,&r)||!owner(a,1)||fresh(a,1)!=vi||address(a)!=1||flags(a,"other0",&readback)||!(readback&1))return EIO;
 a->phase=DA_ADDRESS;return 0;
}
int da_set_route(DAVita *a){if(!a||a->phase!=DA_ADDRESS||!route_guard(a,&a->route.spec,1))return EACCES;a->phase=DA_ATTACHED;int rc=vt_host_route_add(&a->route);if(rc)return rc;a->phase=DA_LIVE;return 0;}
int da_add(DAVita *a){int rc=da_set_address(a);return rc?rc:da_set_route(a);}
int da_live(DAVita *a){return a&&a->phase==DA_LIVE?vt_host_route_live(&a->route):ESTALE;}
int da_remove(DAVita *a){
 if(!a||!owner(a,1))return EACCES;
 /* No address write was attempted. Independently recheck the fallback;
  * do not infer permission to delete anything from an empty phase. */
 if(a->phase==DA_CAPTURED){if(vt_host_route_pre_alias(&a->route))return ESTALE;a->phase=DA_CLOSED;return 0;}
 if(a->phase!=DA_LIVE&&a->phase!=DA_ATTACHED&&a->phase!=DA_ADDRESS)return EACCES;
 if(fresh(a,1)!=a->route.spec.virt||address(a)!=1)return EACCES;
 if(a->route.state==HR_LIVE){int rc=vt_host_route_remove(&a->route);if(rc)return rc;}
 if(a->route.state!=HR_CLOSED&&a->route.state!=HR_NEW)return EACCES;
 /* A known address may exist before the link event or route add. Require
  * exact interface, alias, peer fallback and quiescence, not RUNNING. */
 if(vt_host_route_peer_fallback(&a->route)||!owner(a,1)||fresh(a,1)!=a->route.spec.virt||address(a)!=1)return EACCES;
 Req r;req(&r,"other0");sin_init(&r.u.addr,a->route.spec.own);a->phase=DA_UNCERTAIN;if(sceNetSyscallIoctl(a->fd,DEL,&r)||address(a)!=0||vt_host_route_pre_alias(&a->route))return EIO;
 a->phase=DA_CLOSED;return 0;
}
