#ifndef VT_NATIVE_ROUTE_READ_H
#define VT_NATIVE_ROUTE_READ_H
#include <psp2kern/netps.h>
#include <psp2kern/kernel/sysmem.h>
/* Adapt the existing legacy core AF_ROUTE ABI: kernel send, receive into
 * the current syscall's checked user buffer, then parse a private copy.
 * Serialized by the native mailbox lock. No socket owned by the old daemon. */
static uint8_t sl_route_reply[RCAP] __attribute__((aligned(4)));
static uint32_t sl_route_seq;
typedef struct { void *scratch; SceUID pid; uint32_t epoch; int (*admit)(void *); const VtRouteRecord *record; } SlReadContext;
static int sl_scratch_ok(void *u,SceUID p){
 uintptr_t x=(uintptr_t)u;if(!u||(x&3u)||x>UINTPTR_MAX-RCAP)return 0;
 SceUID a=ksceKernelFindProcMemBlockByAddr(p,u,0),b=ksceKernelFindProcMemBlockByAddr(p,(void *)(x+RCAP-1),0);
 return a>=0&&a==b;
}
static int sl_route_context(SlReadContext *c){
 return c&&np_kernel_io()&&np_epoch==c->epoch&&ksceKernelGetProcessId()==c->pid&&(!c->admit?!sl_dead():c->admit(c))&&sl_scratch_ok(c->scratch,c->pid);
}
static int sl_route_exchange(SlReadContext *c,const uint8_t *q,unsigned n,uint32_t seq,const char *name,Detail *out){
 if(!sl_route_context(c)||!n)return 0;
 int f=ksceNetSocket("vt_native_route",17,SCE_NET_SOCK_RAW,0);if(f<0)return 0;
 int nb=1,ok=0;
 if(!ksceNetSetsockopt(f,SCE_NET_SOL_SOCKET,SCE_NET_SO_NBIO,&nb,sizeof nb)&&sl_route_context(c)&&ksceNetSend(f,q,n,SCE_NET_MSG_DONTWAIT)==(int)n){
  for(unsigned j=0;j<40&&sl_route_context(c);j++){
   int k=ksceNetRecv(f,c->scratch,RCAP,SCE_NET_MSG_DONTWAIT);
   if(k==0||k==-35||(uint32_t)k==(uint32_t)SCE_NET_ERROR_EWOULDBLOCK){ksceKernelDelayThread(1000);continue;}
   if(k<0||(unsigned)k>RCAP||ksceKernelMemcpyUserToKernel(sl_route_reply,c->scratch,k))break;
   int a=out?hr_parse(sl_route_reply,(size_t)k,seq,name,out):hr_ack(sl_route_reply,(size_t)k,HR_DEL,seq);if(!a)continue;ok=a==1;break;
  }
 }
 memset(sl_route_reply,0,sizeof sl_route_reply);
 return !ksceNetClose(f)&&ok&&sl_route_context(c);
}
static int sl_route_read_mask(void *v,uint32_t ip,int masked,uint32_t mask,const char *name,Detail *out){
 SlReadContext *c=v;
 if(!out||!sl_route_context(c)||sl_route_seq==UINT32_MAX||(!masked&&!ip))return 0;
 uint32_t seq=++sl_route_seq;uint8_t q[RH+32] __attribute__((aligned(4)));unsigned n=request(q,!masked,seq);w32(q+RH+4,ip);if(masked)w32(q+RH+20,mask);
 return sl_route_exchange(c,q,n,seq,name,out);
}
static int sl_route_read(void *v,uint32_t ip,int def,const char *name,Detail *out){
 if(def?ip!=0:!ip)return 0;
 return sl_route_read_mask(v,ip,def,0,name,out);
}
/* Exact route-delete backend, never generic socket writes. Only an explicit
 * recovery context with an independent admission proof may reach it. */
int sl_route_remove(void *v,const HRSpec *s,const Detail *expected){
 SlReadContext *c=v;Detail d={0};
 if(!c||!c->admit||!c->record||c->record->phase!=VRR_INSTALLED||!s||!expected||!sl_route_context(c))return ESTALE;
 const VtRouteIntent *i=&c->record->intent;unsigned j=0;
 for(;j<i->count;j++)if(i->peers[j]==s->peer)break;
 if(j==i->count||s->own!=i->own||s->wifi!=i->wifi||s->virt!=i->virt||s->owner!=i->session||!mr_same(expected,&c->record->report.installed[j]))return EACCES;
 if(!sl_route_read(c,s->peer,0,"other0",&d)||!hr_exact(s,&d)||!mr_same(expected,&d)||!sl_route_context(c)||sl_route_seq==UINT32_MAX)return ESTALE;
 uint32_t seq=++sl_route_seq;uint8_t q[RH+68] __attribute__((aligned(4)));unsigned n=hr_request(s,HR_DEL,seq,q,sizeof q);
 return sl_route_exchange(c,q,n,seq,NULL,NULL)?0:EIO;
}
#endif
