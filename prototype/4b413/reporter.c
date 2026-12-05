/* SceShell diagnostic reporter. No sockets carrying traffic, no route
 * mutation, no power tick. Only sample after the kernel's completed wake.
 * A state change during reads discards the sample. */
#include <stdint.h>
#include <string.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/kernel/modulemgr.h>
#include <psp2/net/net.h>
#include <psp2/net/netctl.h>
#include <psp2/net/net_syscalls.h>
#include "../4b2f2/index-list.h"
#include "event_latch.h"
#include "../4b3f7/wake_ready.h"
extern int vtWakePoll(void);
extern int vtWakeSampleNeeded(uint32_t);
#include "wake_report.h"
extern int vtWakeReportV2(const void *,unsigned);
static unsigned running;
static SceUID tid=-1;
static Buffer a,b;
static uint32_t ipv4(int code){
 SceNetCtlInfo i={0};if(sceNetCtlInetGetInfo(code,&i)<0)return 0;
 uint32_t ip=0;const char *s=i.ip_address,*end=s+sizeof i.ip_address;
 for(unsigned part=0;part<4;part++){
  unsigned v=0,n=0;
  while(s<end&&*s>='0'&&*s<='9'){if(++n>3)return 0;v=v*10+(unsigned)(*s++-'0');}
  if(!n||v>255||s==end)return 0;
  ip=(ip<<8)|v;
  if(part!=3&&*s++!='.')return 0;
 }
 return s<end&&!*s?ip:0;
}
static unsigned wlan_index(void){
 prepare(&a);int n=sceNetSyscallGetIfList(a.data,COUNT);
 prepare(&b);int m=sceNetSyscallGetIfList(b.data,COUNT);
 if(!unique_indices(&a,n)||!unique_indices(&b,m)||!stable_names(&a,n,&b,m)||!preserved_indices(&a,n,&b,m))return 0;
 int i=locate(&a,n,"wlan0");return i<0?0:list_index(row(&a,i));
}
typedef struct{char name[16];union{uint16_t flags;uint8_t bytes[16];} u;} FlagReq;
_Static_assert(sizeof(FlagReq)==32,"flags ABI");
static unsigned iface_flags(int fd,const char *name){
 FlagReq r={0};memcpy(r.name,name,strlen(name));
 return sceNetSyscallIoctl(fd,0xc0206911u,&r)==0?r.u.flags:0xffffu;
}
static int reporter(SceSize n,void *p){
 (void)n;(void)p;int inited=0;uint32_t word=0,done=0,last_ip=0,last_gw=0;
 unsigned streak=0;uint64_t last=0;
 while(__atomic_load_n(&running,__ATOMIC_ACQUIRE)){
  int w=vtWakePoll();
  if(w>0&&((unsigned)w&3)==EL_WAKE){
   /* Delay after first observation; no NetCtl/route calls immediately
    * on system resume. Kernel separately checks its own settle interval. */
   if((uint32_t)w!=word){word=(uint32_t)w;streak=0;last=0;sceKernelDelayThread(2000000);continue;}
   if(done==word&&vtWakeSampleNeeded(word)!=1){streak=0;last=0;sceKernelDelayThread(1000000);continue;}
   if(vtWakePoll()!=w)continue;
   if(!inited){int r=sceNetCtlInit();inited=r>=0||(unsigned)r==0x80412102u;}
   int state=-1,rc=inited?sceNetCtlInetGetState(&state):-1;
   uint32_t ip=0,gw=0,idx=0,fl=0xffffffffu;
   if(rc>=0&&state==3&&vtWakePoll()==w){
    ip=ipv4(SCE_NETCTL_INFO_GET_IP_ADDRESS);gw=ipv4(SCE_NETCTL_INFO_GET_DEFAULT_ROUTE);
    uint64_t now=sceKernelGetSystemTimeWide()/1000u;
    if(wr_valid_ipv4(ip)&&wr_valid_ipv4(gw)){
     if(last&&now>=last&&now-last>=500&&now-last<=1500&&ip==last_ip&&gw==last_gw){if(streak<3)streak++;}
     else streak=1;
     last=now;last_ip=ip;last_gw=gw;
    }else{streak=0;last=0;}
    if(streak>=3&&vtWakePoll()==w){
     idx=wlan_index();
     /* Flags are diagnostic, not ownership proof. Fresh short-lived
      * ioctl socket only after connected state and a known address. */
     if(idx&&vtWakePoll()==w){
      int fd=sceNetSyscallSocket("vt_wake_flags",SCE_NET_AF_INET,SCE_NET_SOCK_DGRAM,0);
      if(fd>=0){unsigned wf=iface_flags(fd,"wlan0"),vf=iface_flags(fd,"other0");(void)sceNetSyscallClose(fd);fl=(wf<<16)|vf;}
     }
    }
   }else{streak=0;last=0;}
   WakeReportV2 sample={.word=(uint32_t)w,.state=rc<0?-1:state,.ip=ip,.gw=gw,.iface=idx,.flags=fl};
   if(vtWakePoll()==w&&vtWakeReportV2(&sample,sizeof sample)==WR_CHECK)done=word;
  }
  sceKernelDelayThread(1000000);
 }
 return 0;
}
int module_start(SceSize n,const void *p){
 (void)n;(void)p;__atomic_store_n(&running,1,__ATOMIC_RELEASE);
 tid=sceKernelCreateThread("vt_wake_ready",reporter,0x10000100,0x4000,0,0,0);
 if(tid<0)return tid;
 int rc=sceKernelStartThread(tid,0,0);
 if(rc<0){sceKernelDeleteThread(tid);tid=-1;return rc;}
 return SCE_KERNEL_START_SUCCESS;
}
int module_stop(SceSize n,const void *p){
 (void)n;(void)p;__atomic_store_n(&running,0,__ATOMIC_RELEASE);
 unsigned timeout=2000000;int status=0;
 if(tid>=0&&sceKernelWaitThreadEnd(tid,&status,&timeout)<0)return SCE_KERNEL_STOP_CANCEL;
 if(tid>=0)sceKernelDeleteThread(tid);
 tid=-1;return SCE_KERNEL_STOP_SUCCESS;
}
