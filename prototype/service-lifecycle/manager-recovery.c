/* One explicit transaction in the service manager's main thread, with
 * an already initialized local network context and the resident API.
 * No launch reservation reset, no new child and no automatic restart. */
#include <psp2/net/net.h>
#include <psp2/net/net_syscalls.h>
#include <psp2/kernel/threadmgr.h>
#include <errno.h>
#include "../native-sleep-isolated/generated-bg91-simple-owner/pilot70-wire.h"
#include "../native-sleep-isolated/generated-bg91-simple-owner/wake_identity.h"
#include "../native-sleep-isolated/generated-bg91-simple-owner/local-wire.h"
#include "../4b31a/mask-read.h"
typedef int (*NativeCall)(void *,unsigned);
typedef struct {uint8_t len,family;uint16_t port;uint32_t addr;uint8_t zero[8];} Sin;
typedef struct {char name[16];Sin addr;} Req;
typedef struct {char name[16];Sin addr,brd,mask;} Alias;
_Static_assert(sizeof(Sin)==16&&sizeof(Req)==32&&sizeof(Alias)==64,"alias ABI");
enum { GET=0xc0206921u,MASK=0xc0206925u,FLAGS=0xc0206911u,DEL=0x80206919u,ADD=0x8040691au };
static Buffer first,second;
static const uint8_t mac[6]={2,0x56,0x54,0x91,1,1};
static void init_req(Req *r,const char *name){memset(r,0,sizeof *r);memcpy(r->name,name,strlen(name));}
static int call(NativeCall api,unsigned op,P69Message *m){
 for(unsigned i=0;i<40;i++){memset(m,0,sizeof *m);m->op=op;int rc=api(m,sizeof *m);if(rc!=EAGAIN)return !rc;sceKernelDelayThread(3000);}return 0;
}
static int same(const P69Message *a,const P69Message *b){return a->session&&a->session==b->session&&a->epoch==b->epoch&&a->shell==b->shell&&a->own==b->own&&a->peer==b->peer;}
static int current(NativeCall api,const P69Message *old){P69Message m;return call(api,P97_RECOVERY_INFO,&m)&&same(old,&m);}
static int interface_pair(const P69Message *m,int fd){
 prepare(&first);int a=sceNetSyscallGetIfList(first.data,COUNT);prepare(&second);int b=sceNetSyscallGetIfList(second.data,COUNT);
 if(!stable_names(&first,a,&second,b)||!preserved_indices(&first,a,&second,b))return 0;
 int i=locate(&first,a,"other0"),j=locate(&second,b,"other0"),w=locate(&first,a,"wlan0");
 if(i<0||j<0||w<0||list_index(row(&first,i))!=(m->peer&65535u)||list_index(row(&first,w))!=(m->peer>>16))return 0;
 unsigned x=wake_mac_mask(row(&first,i),mac),y=wake_mac_mask(row(&second,j),mac);
 if((x!=1&&x!=3&&x!=9)||x!=y)return 0;
 for(int n=0;n<a;n++)if(n!=i&&wake_mac_mask(row(&first,n),mac))return 0;
 for(int n=0;n<b;n++)if(n!=j&&wake_mac_mask(row(&second,n),mac))return 0;
 if(word(row(&first,i)+0x58)!=1280||word(row(&first,i)+0x5c)!=1280||word(row(&second,j)+0x58)!=1280||word(row(&second,j)+0x5c)!=1280)return 0;
 Req r;init_req(&r,"other0");if(sceNetSyscallIoctl(fd,FLAGS,&r))return 0;uint16_t fl=0;memcpy(&fl,&r.addr,sizeof fl);return (fl&0x441)==0x41;
}
/* -1 unknown/foreign, 0 no alias, 1 old VPN /32, 2 original park alias. */
static int alias_state(int fd,uint32_t own,Req *r){
 init_req(r,"other0");int rc=sceNetSyscallIoctl(fd,GET,r);if(rc==-49||rc==-6)return 0;
 if(rc||r->addr.len!=16||r->addr.family!=2)return -1;
 Req mask;init_req(&mask,"other0");uint32_t bits=0;if(sceNetSyscallIoctl(fd,MASK,&mask)||!mask_read((const uint8_t *)&mask.addr,16,&bits))return -1;
 uint32_t ip=__builtin_bswap32(r->addr.addr);return ip==own&&bits==UINT32_MAX?1:ip==LOCAL_IP&&bits==TEST_MASK?2:-1;
}
static void sin_set(Sin *s,uint32_t ip){memset(s,0,sizeof *s);s->len=16;s->family=2;s->addr=__builtin_bswap32(ip);}
int vt_manager_recover_native(NativeCall api){
 if(!api)return EINVAL;
 P69Message old,m;
 if(!call(api,P97_RECOVERY_INFO,&old)||!old.session||!old.peer)return ESTALE;
 int fd=sceNetSyscallSocket("vt_recover_alias",2,SCE_NET_SOCK_DGRAM,0);if(fd<0)return EIO;
 int rc=ESTALE;Req r;int a=alias_state(fd,old.own,&r);
 if(a<0||(!old.own&&a!=2)||!interface_pair(&old,fd)||!current(api,&old))goto done;
 if(!call(api,P97_RECOVER_ROUTES,&m)||!same(&old,&m))goto done;
 if(!interface_pair(&old,fd)||!current(api,&old))goto done;
 a=alias_state(fd,old.own,&r);if(a<0||(!old.own&&a!=2))goto done;
 if(a==1){if(!current(api,&old)||!interface_pair(&old,fd)||alias_state(fd,old.own,&r)!=1||sceNetSyscallIoctl(fd,DEL,&r))goto done;a=alias_state(fd,old.own,&r);if(a!=0)goto done;}
 if(a==0){Alias x={0};memcpy(x.name,"other0",7);sin_set(&x.addr,LOCAL_IP);sin_set(&x.brd,TEST_NET+3);sin_set(&x.mask,TEST_MASK);if(!current(api,&old)||!interface_pair(&old,fd)||alias_state(fd,old.own,&r)!=0||sceNetSyscallIoctl(fd,ADD,&x))goto done;}
 if(!interface_pair(&old,fd)||alias_state(fd,old.own,&r)!=2||!call(api,P97_VERIFY_PARKED,&m)||!same(&old,&m))goto done;
 rc=0;
done:if(sceNetSyscallClose(fd))rc=EIO;return rc;
}
