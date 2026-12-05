#include "dynamic_alias.h"
#include "../rebase_gate.h"
#include "idle.h"
#include "control.h"
#include "reentry.h"
#include "../4b31a/mask-read.h"
#include "../../native-sleep-isolated/wake_identity.h"
#include "../../resident-resume/rearm_sequence.h"
#include <psp2/net/net.h>
#include <psp2/net/net_syscalls.h>
#include <errno.h>
enum { FLAGS=0xc0206911u,UP=0x80206910u,ADDR=0xc0206921u,BRD=0xc0206923u,MASK=0xc0206925u,ADD=0x8040691au,DEL=0x80206919u };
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
static unsigned fresh(DAVita *a,int attached){int n=fetch(&a->a),m=fetch(&a->b);if(n<0||m<0)return 0;unsigned vi=(attached||a->resident)?wake_final_index(&a->before,a->count,&a->a,n,&a->b,m,mac):own_index(&a->before,a->count,&a->a,n,&a->b,m,mac);uint32_t wf=0;if(!vi||flags(a,"wlan0",&wf)||wf!=a->wifi_flags)return 0;return vi;}
static int address(DAVita *a){Req r;req(&r,"other0");int rc=sceNetSyscallIoctl(a->fd,ADDR,&r);if(rc==-49||rc==-6)return 0;if(rc||r.u.addr.len!=16||r.u.addr.family!=2||__builtin_bswap32(r.u.addr.addr)!=a->route.spec.own)return -1;req(&r,"other0");uint32_t mask=0;rc=sceNetSyscallIoctl(a->fd,MASK,&r);return !rc&&mask_read(r.u.bytes,sizeof r.u.bytes,&mask)&&mask==UINT32_MAX?1:-1;}
/* A /32 unicast address must not also be the configured broadcast.
 * Query the existing BSD SIOCGIFBRDADDR ABI; never change the prefix. */
static int broadcast_ok(DAVita *a){Req r;req(&r,"other0");return !sceNetSyscallIoctl(a->fd,BRD,&r)&&r.u.addr.len==16&&r.u.addr.family==2&&__builtin_bswap32(r.u.addr.addr)==UINT32_MAX;}
static int route_guard(void *v,const HRSpec *s,int quiet){
 DAVita *a=v;uint32_t fl=0;
 if(!owner(a,quiet)||!(s==&a->route.spec||rb_owns(&a->routes,s))||s->own!=a->route.spec.own||s->owner!=a->route.spec.owner||fresh(a,1)!=s->virt||flags(a,"other0",&fl)||address(a)!=1)return 0;
 if((fl&0x41)==0x41)return 1;
 return quiet&&vtDynamicPhase()==DC_QUIET&&vi_down_verified(a->initial_flags,fl)&&owner(a,1);
}
int da_capture(DAVita *a,const HRSpec *s,uint32_t control,uint32_t relay,const Detail *base,int fd,int (*o)(void *,uint64_t,int),void *ctx){
 if(!a||a->phase||!s||s->virt||!dr_tail(s->own)||!dr_tail(s->peer)||s->own==s->peer||!s->owner||!s->wifi||fd<0||!o||!base||!mr_default(base,s->wifi))return EINVAL;
 a->route.spec=*s;a->route.baseline=*base;a->route.control=control;a->route.relay=relay;a->fd=fd;a->owner=o;a->ctx=ctx;
 if(!owner(a,1)||flags(a,"wlan0",&a->wifi_flags)||!(a->wifi_flags&1)||vt_host_route_pre_alias(&a->route))return EACCES;
 int n=fetch(&a->a),m=fetch(&a->b);if(n<0||m!=n||!stable_names(&a->a,n,&a->b,m)||!preserved_indices(&a->a,n,&a->b,m))return EACCES;
 int w=locate(&a->a,n,"wlan0"),l=locate(&a->a,n,"lo0");if(w<0||l<0||list_index(row(&a->a,w))!=s->wifi)return EACCES;
 int resident=locate(&a->a,n,"other0")>=0;
 for(unsigned i=resident?1:0;i<8;i++){char name[]="other0";name[5]='0'+i;uint32_t f=0;if(flags(a,name,&f)!=-6)return EACCES;}
 if(resident){
  uint32_t fl=0;
  if(vtDynamicPhase()!=DC_RESTORED||!reentry_baseline(&a->before,&a->count,&a->a,n,&a->b,m,mac,s->wifi)||flags(a,"other0",&fl)||(fl!=0x8802u&&fl!=0x8c02u)||address(a)!=0)return EACCES;
  a->initial_flags=fl;a->resident=1;
 }else{a->before=a->a;a->count=n;}
 a->phase=DA_CAPTURED;return 0;
}
/* No interface attach or configuration writes. The caller must already
 * hold the independently issued kernel rearm authorization. The retained
 * alias metadata is a consistency check, not authority by itself. */
int da_recapture(DAVita *a,const DAVita *old,const HRSpec *s,uint32_t control,uint32_t relay,const Detail *base,int fd,unsigned index,int (*o)(void *,uint64_t,int),void *ctx){
 if(!a||!old||a==old||a->phase||old->phase!=DA_IDLE||!s||s->virt||!s->owner||s->owner==old->route.spec.owner||s->own!=old->route.spec.own||s->wifi!=old->route.spec.wifi||!index||index!=old->route.spec.virt||fd<0||!o||!base||!mr_default(base,s->wifi)||!rebase_default(base,s->wifi,index))return EINVAL;
 a->route.spec=*s;a->route.baseline=*base;a->route.control=control;a->route.relay=relay;a->fd=fd;a->owner=o;a->ctx=ctx;a->resident=1;a->before=old->before;a->count=old->count;a->wifi_flags=old->wifi_flags;
 uint32_t fl=0;
 if(!owner(a,1)||fresh(a,1)!=index||flags(a,"other0",&fl)||!vi_down_verified(old->initial_flags,fl)||address(a)!=0||vt_host_route_pre_alias(&a->route)||!owner(a,1))return EACCES;
 a->initial_flags=fl;a->phase=DA_CAPTURED;return 0;
}
static const RouteBatchOps routes_ops={vt_host_route_pre_alias,vt_host_route_peer_fallback,vt_host_route_add,vt_host_route_live,vt_host_route_remove};
int da_prepare_network_routes(DAVita *a,const NPPlan *p,const NURelays *relays){
 if(!a||!p||a->phase!=DA_CAPTURED||p->owner!=a->route.spec.owner||p->own!=a->route.spec.own||
    p->control!=a->route.control||p->relay!=a->route.relay||!p->count||p->count>NP_PEERS||p->peers[0].ip!=a->route.spec.peer||!owner(a,1))return EACCES;
 if(!nu_valid(relays)||relays->ip[0]!=p->relay)return EINVAL;
 a->route.relays=*relays;if(vt_host_route_pre_alias(&a->route))return ESTALE;
 uint32_t ips[NP_PEERS];for(unsigned i=0;i<p->count;i++)ips[i]=p->peers[i].ip;
 return rb_prepare(&a->routes,&a->route,ips,p->count,&routes_ops);
}
static int all_fallback(DAVita *a){
 for(unsigned i=0;i<a->routes.count;i++)if(vt_host_route_peer_fallback(&a->routes.entries[i]))return ESTALE;
 return vt_host_route_peer_fallback(&a->route);
}
static int all_pre_alias(DAVita *a){
 if(vt_host_route_pre_alias(&a->route))return ESTALE;
 for(unsigned i=0;i<a->routes.count;i++)if(vt_host_route_pre_alias(&a->routes.entries[i]))return ESTALE;
 return 0;
}
int da_set_address(DAVita *a){
 if(!a||a->phase!=DA_CAPTURED||!a->routes.count||!owner(a,1)||all_pre_alias(a))return EACCES;
 unsigned vi=fresh(a,0);uint32_t fl=0;if(!vi||vi==a->route.spec.wifi||flags(a,"other0",&fl)||(fl&1)||address(a)!=0||vt_host_route_pre_alias(&a->route)||!owner(a,1))return EACCES;
 if(fl&(VI_UP|VI_RUNNING))return EACCES;
 if(rb_bind(&a->routes,vi,route_guard,a))return EACCES;
 a->initial_flags=fl;a->route.spec.virt=vi;a->route.guard=route_guard;a->route.ctx=a;
 Add x={0};memcpy(x.name,"other0",7);sin_init(&x.addr,a->route.spec.own);sin_init(&x.mask,UINT32_MAX);sin_init(&x.brd,UINT32_MAX);
 a->phase=DA_UNCERTAIN;if(sceNetSyscallIoctl(a->fd,ADD,&x)||!owner(a,1)||fresh(a,1)!=vi||address(a)!=1)return EIO;
 Req r;req(&r,"other0");r.u.flags=(uint16_t)(fl|1);uint32_t readback=0;if(sceNetSyscallIoctl(a->fd,UP,&r)||!owner(a,1)||fresh(a,1)!=vi||address(a)!=1||flags(a,"other0",&readback)||!(readback&1))return EIO;
 a->phase=DA_ADDRESS;return broadcast_ok(a)?0:EIO;
}
int da_set_route(DAVita *a){if(!a||a->phase!=DA_ADDRESS||!broadcast_ok(a)||!route_guard(a,&a->route.spec,1))return EACCES;a->phase=DA_ATTACHED;int rc=rb_add(&a->routes,&routes_ops);if(rc)return rc;a->phase=DA_LIVE;return 0;}
int da_add(DAVita *a){int rc=da_set_address(a);return rc?rc:da_set_route(a);}
int da_live(DAVita *a){return a&&a->phase==DA_LIVE?rb_live(&a->routes,&routes_ops):ESTALE;}
extern int vt_host_route_retire_preflight(HRVita *);
int da_retire_ready(DAVita *a){
 if(!a||!owner(a,1)||vt_host_route_underlay(&a->route))return 0;
 if(a->phase==DA_CAPTURED)return !all_pre_alias(a);
 if(a->phase!=DA_LIVE&&a->phase!=DA_ATTACHED&&a->phase!=DA_ADDRESS)return 0;
 if(fresh(a,1)!=a->route.spec.virt||address(a)!=1||!a->routes.count)return 0;
 for(unsigned i=0;i<a->routes.count;i++)
  if(vt_host_route_retire_preflight(&a->routes.entries[i]))return 0;
 return owner(a,1)&&fresh(a,1)==a->route.spec.virt&&address(a)==1;
}
extern int vt_host_route_read_default(HRVita *,Detail *);
 /* Only local expected-route metadata changes here. No kernel route write.
  * Restore the old expectation after each read-only probe. */
 static void retire_baseline(DAVita *a,const Detail *d){
  a->route.baseline=*d;
  for(unsigned i=0;i<a->routes.count;i++)a->routes.entries[i].baseline=*d;
 }
 int da_retire_sample(DAVita *a,Detail *out){
  if(!a||!out||!owner(a,1)||a->routes.count>NP_PEERS)return 0;
  Detail prior=a->route.baseline,d={0},last={0};
  for(unsigned i=0;i<a->routes.count;i++)if(!mr_same(&prior,&a->routes.entries[i].baseline))return 0;
  if(!vt_host_route_read_default(&a->route,&d))return 0;
  retire_baseline(a,&d);
  int ok=da_retire_ready(a)&&vt_host_route_read_default(&a->route,&last)&&mr_same(&d,&last)&&owner(a,1);
  retire_baseline(a,&prior);
  if(ok)*out=d;
  return ok;
 }
 int da_retire_commit(DAVita *a,const RebaseGate *gate){
  Detail d={0};
  if(!a||!gate||!da_retire_sample(a,&d)||!rebase_commit(gate,&d,a->route.spec.wifi,a->route.spec.virt))return 0;
  retire_baseline(a,&d);return 1;
 }
 int da_remove(DAVita *a){
 if(!a)return EACCES;
 a->cleanup_stage=1;if(!owner(a,1))return EACCES;
 /* No address write was attempted. Independently recheck the fallback;
  * do not infer permission to delete anything from an empty phase. */
 if(a->phase==DA_CAPTURED){if(all_pre_alias(a))return ESTALE;a->phase=DA_CLOSED;return 0;}
 if(a->phase!=DA_LIVE&&a->phase!=DA_ATTACHED&&a->phase!=DA_ADDRESS)return EACCES;
 a->cleanup_stage=2;if(fresh(a,1)!=a->route.spec.virt||address(a)!=1)return EACCES;
 a->cleanup_stage=3;if(a->routes.count){int rc=rb_remove(&a->routes,&routes_ops);if(rc)return rc;}else return EACCES;
 /* A known address may exist before the link event or route add. Require
  * exact interface, alias, peer fallback and quiescence, not RUNNING. */
 a->cleanup_stage=4;if(all_fallback(a)||!owner(a,1)||fresh(a,1)!=a->route.spec.virt||address(a)!=1)return EACCES;
 a->cleanup_stage=5;Req r;req(&r,"other0");sin_init(&r.u.addr,a->route.spec.own);a->phase=DA_UNCERTAIN;if(sceNetSyscallIoctl(a->fd,DEL,&r)||address(a)!=0||all_pre_alias(a))return EIO;
 /* Route and address gone, but the interface must also be idle.
  * Recheck identity and fallback before touching its own flags. */
 a->cleanup_stage=6;uint32_t fl=0,rb=0;uint16_t target=0;
 if(!owner(a,1)||fresh(a,1)!=a->route.spec.virt||address(a)!=0||flags(a,"other0",&fl)||!vi_down_request(a->initial_flags,fl,&target))return EIO;
 req(&r,"other0");r.u.flags=target;
 a->cleanup_stage=7;if((fl&VI_UP)&&sceNetSyscallIoctl(a->fd,UP,&r))return EIO;
 a->cleanup_stage=8;if(!owner(a,1)||fresh(a,1)!=a->route.spec.virt||flags(a,"other0",&rb)||!vi_down_verified(a->initial_flags,rb)||address(a)!=0||all_pre_alias(a))return EIO;
 a->idle_flags=rb;a->phase=DA_IDLE;a->cleanup_stage=0;return 0;
}

/* Existing owner only. Never remove the alias or create a new interface.
 * The caller must hold a kernel-issued pause lease that is revoked on
 * power generation change, stop, or owner loss. It is checked on every
 * operation; the old DA_LIVE state is preserved on success. */
#include "../../resident-resume/retain_repair.h"
extern unsigned vt_host_route_resume_state(HRVita *);
extern int vt_host_route_resume_add(HRVita *,int (*)(void *),void *);
typedef struct { DAVita *a;uint32_t wake;int (*authorized)(uint32_t); } RetainContext;
static int retain_lease(void *v){RetainContext *c=v;return c->a&&c->authorized&&c->authorized(c->wake)&&c->a->phase==DA_LIVE&&owner(c->a,0);}
static unsigned retain_iface(void *v){
 RetainContext *c=v;DAVita *a=c->a;uint32_t fl=0;
 if(!retain_lease(v)||fresh(a,1)!=a->route.spec.virt||address(a)!=1||!broadcast_ok(a)||flags(a,"other0",&fl)||!retain_lease(v))return RP_UNKNOWN;
 if(rs_flags(a->initial_flags,fl)==RS_RUNNING)return RP_EXACT;
 return vi_down_verified(a->initial_flags,fl)?RP_MISSING:RP_UNKNOWN;
}
static unsigned retain_route(void *v,unsigned i){RetainContext *c=v;return retain_lease(v)&&i<c->a->routes.count?vt_host_route_resume_state(&c->a->routes.entries[i]):RP_UNKNOWN;}
static int retain_enable(void *v){
 RetainContext *c=v;DAVita *a=c->a;uint32_t fl=0;
 if(retain_iface(v)!=RP_MISSING||flags(a,"other0",&fl)||!vi_down_verified(a->initial_flags,fl)||!retain_lease(v))return 0;
 Req q;req(&q,"other0");q.u.flags=(uint16_t)(fl|VI_UP);
 return !sceNetSyscallIoctl(a->fd,UP,&q)&&retain_lease(v);
}
static int retain_add(void *v,unsigned i){RetainContext *c=v;return retain_lease(v)&&i<c->a->routes.count&&vt_host_route_resume_add(&c->a->routes.entries[i],retain_lease,v);}
unsigned da_resume_retained(DAVita *a,uint32_t wake,int (*authorized)(uint32_t)){
 if(!a||!authorized||(wake&3u)!=2u)return RP_FAILED;
 RetainContext c={a,wake,authorized};RetainRepair o={&c,retain_lease,retain_iface,retain_route,retain_enable,retain_add};
 /* Restore admin UP before classifying any peer routes. The paused
  * native worker independently observes UP and sends link-up. Do not
  * confuse the transitional UP-only state with a missing alias. */
 uint32_t fl=0;
 int lease=retain_lease(&c),identity=lease&&fresh(a,1)==a->route.spec.virt;
 int alias_ok=identity&&address(a)==1&&broadcast_ok(a);
 int underlay=alias_ok&&!vt_host_route_underlay(&a->route);
 unsigned state=underlay&&!flags(a,"other0",&fl)?rs_flags(a->initial_flags,fl):RS_UNKNOWN;
 unsigned action=rs_action(state,lease,identity,alias_ok,underlay);
 if(action==RS_ENABLE)return retain_enable(&c)?RP_WAIT:RP_FAILED;
 if(action==RS_WAIT)return retain_lease(&c)?RP_WAIT:RP_FAILED;
 if(action!=RS_ROUTES||!retain_lease(&c))return RP_FAILED;
 return rp_reconcile(&o,a->routes.count);
}
