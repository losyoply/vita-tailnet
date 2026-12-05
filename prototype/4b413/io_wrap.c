/* Linked only into the test background App; no global hooks. */
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/kernel/threadmgr.h>
#include "io_admission.h"
extern int vt_thread_publish(int),vt_thread_admit(int);
int vt_io_generation(int g){return vt_thread_publish(g);}
static int permit(int cleanup){
 for(;;){
  int d=vt_thread_admit(cleanup);
  if(d==IO_ALLOW)return 1;
  if(d==IO_DENY)return 0;
  sceKernelDelayThread(100000);
 }
}
#define WRAP(n,mode,decl,args) \
 extern __typeof__(n) __real_##n; \
 int __wrap_##n decl {if(!permit(mode))return (int)SCE_NET_ERROR_ENETDOWN;return __real_##n args;}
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
