/* BG93 link-local syscall adapter. No global hooks or foreign descriptors.
 * In-flight calls and abort pins have independent lifetimes. */
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/io/fcntl.h>
#include <stdio.h>
#include "io_admission.h"
#include "../../release-service/abort-runtime.h"
extern int vt_thread_publish(int),vt_thread_admit(int),vt92_cancelled(void),vtWakeIoGate(void);
extern void vt90_checkpoint(void);
static ARState ar;
static unsigned ar_busy,ar_reported;
static void alock(void){while(__atomic_exchange_n(&ar_busy,1,__ATOMIC_ACQUIRE))sceKernelDelayThread(1000);}
static void aunlock(void){__atomic_store_n(&ar_busy,0,__ATOMIC_RELEASE);}
static void ar_log(const char *key,int value){char b[96];int n=snprintf(b,sizeof b,"%s=%d\n",key,value);int f=sceIoOpen("ux0:data/VitaTailnet/runtime/vita-tailnet-abort-93.txt",SCE_O_WRONLY|SCE_O_CREAT|SCE_O_APPEND,0666);if(f>=0){if(n>0&&n<(int)sizeof b)sceIoWrite(f,b,n);sceIoClose(f);}}
/* Read-only numeric snapshot on explicit recovery failure, not per poll. */
void vt93_recovery_snapshot(void){unsigned active=0,pinned=0,poison=0,armed=0;alock();for(unsigned i=0;i<AO_CAP;i++){active+=!!ar.reg.e[i].active;pinned+=!!ar.reg.e[i].pinned;}poison=ar.poison;armed=!!ar.session;aunlock();ar_log("recovery_active_descriptors",active);ar_log("recovery_pinned_descriptors",pinned);ar_log("recovery_registry_poison",poison);ar_log("recovery_abort_armed",armed);}
static int vt_login_io_generation(int g){alock();int ok=ar_empty(&ar)&&!ar.session&&ar.reg.generation<UINT32_MAX&&vt_thread_publish(g)&&ar_publish(&ar);aunlock();return ok;}
int vt93_arm_abort(uint32_t session,int gate){alock();int ok=ar_arm(&ar,session,gate);if(ok)ar_reported=0;aunlock();return ok;}
void vt93_disarm_abort(uint32_t session){alock();ar_disarm(&ar,session);aunlock();}
/* Observer calls only this entry. Repeat at the sampling cadence to cover
 * registration-before-entry races. A verified later awake gate permits
 * cancellation of OLD resources, not any new data or route mutation. */
void vt93_abort_poll(uint32_t session,int gate){if(gate<0||vtWakeIoGate()!=gate)return;alock();AOTicket t=ar_next_abort(&ar,session,gate);aunlock();if(!t.serial)return;
 int rc=(int)SCE_NET_ERROR_ENETDOWN;
 if(vtWakeIoGate()==gate)rc=t.kind==AO_SOCKET?sceNetSocketAbort(t.id,0):sceNetEpollAbort(t.id,0);
 alock();if(!ao_unpin(&ar.reg,t))ar.poison=1;unsigned report=ar_reported<16;if(report)ar_reported++;aunlock();
 if(report){ar_log("abort_kind",(int)t.kind);ar_log("abort_rc",rc);}}
static int permit(int cleanup){vt90_checkpoint();for(;;){int d=vt_thread_admit(cleanup);if(d==IO_ALLOW)return cleanup||!vt92_cancelled();if(d==IO_DENY||(!cleanup&&vt92_cancelled()))return 0;sceKernelDelayThread(100000);}}
static int created(unsigned kind,int id){if(id<0)return id;alock();AOTicket t=ao_add(&ar.reg,kind,id);if(!t.serial)ar.poison=1;aunlock();if(!t.serial){ar_log("untracked_create",(int)kind);return (int)SCE_NET_ERROR_ENETDOWN;}return id;}
static AOTicket begin(unsigned kind,int id){AOTicket t={0};if(!permit(0))return t;alock();t=ar_lookup(&ar,kind,id);if(!ar_begin(&ar,t))t=(AOTicket){0};aunlock();return t;}
static void returned(AOTicket t){alock();if(!ao_return(&ar.reg,t))ar.poison=1;aunlock();}
/* Close waits only for a cancellation pin to be released, not indefinitely
 * for an arbitrary worker. Failed/ambiguous close keeps the registry live. */
static AOTicket close_begin(unsigned kind,int id){AOTicket none={0};if(!permit(1))return none;for(unsigned i=0;i<200;i++){alock();AOTicket t=ar_lookup(&ar,kind,id);AOEntry *e=ao_find(&ar.reg,t);int ok=ao_begin_close(&ar.reg,t);unsigned retry=e&&e->pinned&&!e->closing;aunlock();if(ok)return t;if(!retry)break;sceKernelDelayThread(10000);}ar_log("close_not_proven",(int)kind);return none;}
static int closed(AOTicket t,int rc){alock();if(!ao_closed(&ar.reg,t,rc>=0))ar.poison=1;aunlock();return rc;}
#define ERR ((int)SCE_NET_ERROR_ENETDOWN)
#define SIMPLE(n,mode,decl,args) extern __typeof__(n) __real_##n; int vt_login_##n decl {if(!permit(mode))return ERR;return __real_##n args;}
#define CREATE(n,kind,decl,args) extern __typeof__(n) __real_##n; int vt_login_##n decl {if(!permit(0))return ERR;return created(kind,__real_##n args);}
#define TRACK(n,kind,fd,decl,args) extern __typeof__(n) __real_##n; int vt_login_##n decl {AOTicket t=begin(kind,fd);if(!t.serial)return ERR;int rc=__real_##n args;returned(t);return rc;}
#define CLOSE(n,kind,fd,decl,args) extern __typeof__(n) __real_##n; int vt_login_##n decl {AOTicket t=close_begin(kind,fd);if(!t.serial)return ERR;return closed(t,__real_##n args);}
SIMPLE(sceNetInit,0,(SceNetInitParam *p),(p))
extern __typeof__(sceNetTerm) __real_sceNetTerm;
int vt_login_sceNetTerm(void){if(!permit(1))return ERR;alock();int empty=ar_empty(&ar);aunlock();return empty?__real_sceNetTerm():ERR;}
SIMPLE(sceNetCtlInit,0,(void),())
SIMPLE(sceNetCtlInetGetState,1,(int *s),(s))
CREATE(sceNetSocket,AO_SOCKET,(const char *n,int d,int type,int p),(n,d,type,p))
CLOSE(sceNetSocketClose,AO_SOCKET,s,(int s),(s))
extern __typeof__(sceNetAccept) __real_sceNetAccept;
int vt_login_sceNetAccept(int s,SceNetSockaddr *a,unsigned *l){AOTicket t=begin(AO_SOCKET,s);if(!t.serial)return ERR;int rc=created(AO_SOCKET,__real_sceNetAccept(s,a,l));returned(t);return rc;}
TRACK(sceNetBind,AO_SOCKET,s,(int s,const SceNetSockaddr *a,unsigned l),(s,a,l))
TRACK(sceNetConnect,AO_SOCKET,s,(int s,const SceNetSockaddr *a,unsigned l),(s,a,l))
TRACK(sceNetListen,AO_SOCKET,s,(int s,int n),(s,n))
TRACK(sceNetRecv,AO_SOCKET,s,(int s,void *b,unsigned l,int f),(s,b,l,f))
TRACK(sceNetRecvfrom,AO_SOCKET,s,(int s,void *b,unsigned l,int f,SceNetSockaddr *a,unsigned *n),(s,b,l,f,a,n))
TRACK(sceNetSend,AO_SOCKET,s,(int s,const void *b,unsigned l,int f),(s,b,l,f))
TRACK(sceNetSendto,AO_SOCKET,s,(int s,const void *b,unsigned l,int f,const SceNetSockaddr *a,unsigned n),(s,b,l,f,a,n))
TRACK(sceNetGetpeername,AO_SOCKET,s,(int s,SceNetSockaddr *a,unsigned *l),(s,a,l))
TRACK(sceNetGetsockname,AO_SOCKET,s,(int s,SceNetSockaddr *a,unsigned *l),(s,a,l))
TRACK(sceNetGetsockopt,AO_SOCKET,s,(int s,int l,int n,void *v,unsigned *z),(s,l,n,v,z))
TRACK(sceNetSetsockopt,AO_SOCKET,s,(int s,int l,int n,const void *v,unsigned z),(s,l,n,v,z))
CREATE(sceNetEpollCreate,AO_EPOLL,(const char *n,int f),(n,f))
TRACK(sceNetEpollControl,AO_EPOLL,e,(int e,int o,int i,SceNetEpollEvent *v),(e,o,i,v))
TRACK(sceNetEpollWait,AO_EPOLL,e,(int e,SceNetEpollEvent *v,int m,int timeout),(e,v,m,timeout))
CLOSE(sceNetEpollDestroy,AO_EPOLL,e,(int e),(e))
CREATE(sceNetResolverCreate,AO_RESOLVER,(const char *n,SceNetResolverParam *p,int f),(n,p,f))
TRACK(sceNetResolverStartNtoa,AO_RESOLVER,r,(int r,const char *n,SceNetInAddr *a,int timeout,int y,int f),(r,n,a,timeout,y,f))
CLOSE(sceNetResolverDestroy,AO_RESOLVER,r,(int r),(r))


/* Linked only into the test background App; no global hooks. */
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/kernel/threadmgr.h>
#include "io_admission.h"
extern int vt_thread_publish(int),vt_thread_admit(int);
static unsigned resident91;
static int is_resident91(void){return __atomic_load_n(&resident91,__ATOMIC_ACQUIRE)!=0;}
int vt_io_generation(int g){return is_resident91()?vt_thread_publish(g):vt_login_io_generation(g);}
/* Main-thread admission plus exact empty/healthy enrollment registry. */
int vt91_promote_resident(int g){
 if(is_resident91()||g<0||g!=vtWakeIoGate()||!vt_login_io_generation(g))return 0;
 alock();int ok=ar_empty(&ar)&&!ar.session&&g==vtWakeIoGate();
 if(ok)__atomic_store_n(&resident91,1,__ATOMIC_RELEASE);
 aunlock();return ok;
}
extern void vt90_checkpoint(void);
static int permit91(int cleanup){
 vt90_checkpoint();
 for(;;){
  int d=vt_thread_admit(cleanup);
  if(d==IO_ALLOW)return 1;
  if(d==IO_DENY)return 0;
  sceKernelDelayThread(100000);
 }
}
#define WRAP(n,mode,decl,args) \
 extern __typeof__(n) __real_##n; \
 int __wrap_##n decl {if(!is_resident91())return vt_login_##n args;if(!permit91(mode))return (int)SCE_NET_ERROR_ENETDOWN;return __real_##n args;}
WRAP(sceNetInit,0,(SceNetInitParam *p),(p))
WRAP(sceNetTerm,1,(void),())
WRAP(sceNetCtlInit,0,(void),())
WRAP(sceNetCtlInetGetState,1,(int *s),(s))
WRAP(sceNetSocket,0,(const char *n,int d,int t,int p),(n,d,t,p))
WRAP(sceNetSocketClose,1,(int s),(s))
WRAP(sceNetAccept,0,(int s,SceNetSockaddr *a,unsigned *l),(s,a,l))
WRAP(sceNetBind,0,(int s,const SceNetSockaddr *a,unsigned l),(s,a,l))
WRAP(sceNetConnect,0,(int s,const SceNetSockaddr *a,unsigned l),(s,a,l))
WRAP(sceNetListen,0,(int s,int n),(s,n))
WRAP(sceNetRecv,0,(int s,void *b,unsigned l,int f),(s,b,l,f))
WRAP(sceNetRecvfrom,0,(int s,void *b,unsigned l,int f,SceNetSockaddr *a,unsigned *n),(s,b,l,f,a,n))
WRAP(sceNetSend,0,(int s,const void *b,unsigned l,int f),(s,b,l,f))
WRAP(sceNetSendto,0,(int s,const void *b,unsigned l,int f,const SceNetSockaddr *a,unsigned n),(s,b,l,f,a,n))
WRAP(sceNetGetpeername,0,(int s,SceNetSockaddr *a,unsigned *l),(s,a,l))
WRAP(sceNetGetsockname,0,(int s,SceNetSockaddr *a,unsigned *l),(s,a,l))
WRAP(sceNetGetsockopt,0,(int s,int l,int n,void *v,unsigned *z),(s,l,n,v,z))
WRAP(sceNetSetsockopt,0,(int s,int l,int n,const void *v,unsigned z),(s,l,n,v,z))
WRAP(sceNetEpollCreate,0,(const char *n,int f),(n,f))
WRAP(sceNetEpollControl,0,(int e,int o,int i,SceNetEpollEvent *v),(e,o,i,v))
WRAP(sceNetEpollWait,0,(int e,SceNetEpollEvent *v,int m,int t),(e,v,m,t))
WRAP(sceNetEpollDestroy,1,(int e),(e))
WRAP(sceNetResolverCreate,0,(const char *n,SceNetResolverParam *p,int f),(n,p,f))
WRAP(sceNetResolverStartNtoa,0,(int r,const char *n,SceNetInAddr *a,int t,int y,int f),(r,n,a,t,y,f))
WRAP(sceNetResolverDestroy,1,(int r),(r))
