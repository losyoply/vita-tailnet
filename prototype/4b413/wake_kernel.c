/* Separate, observational build. No transport, route writes, keep-awake,
 * automatic module injection or permission to rearm. Boot-resident:
 * SDK has no documented sys-event unregister, so unload is refused. */
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <psp2kern/kernel/cpu.h>
#include <psp2kern/kernel/sysmem.h>
#include "wake_report.h"
#include <psp2kern/io/fcntl.h>
#include <psp2kern/kernel/sysclib.h>
#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/processmgr.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/threadmgr/thread.h>
#include <psp2kern/kernel/sysroot.h>
#include <psp2kern/kernel/suspend.h>
#include "../4b3f8/event_latch.h"
#include "sleep_admission.h"
#include "reporter_health.h"
#include "wake_relink.h"
#include "sample_refresh.h"
#include "../4b3f7/wake_ready.h"
static uint32_t latch,busy,observed,fields[6],ready_word,owner_word,reporter_tick;
static WakeReady model;
static uint64_t flags_at;
static uint32_t refresh_word,refresh_tick;
static uint32_t poll_calls,poll_reject;
static int loader_rc,loader_status;
static SceUID modules[256];
/* Kernel-owned boot worker, not a new exported loader or arbitrary path.
 * Exact fixed module only. Never unload or duplicate an existing module.
 * Do not do module-manager operations from an entered user syscall. */
static void loader_log(int stage,int a,int b){
 char msg[96];int n=snprintf(msg,sizeof msg,"stage=%d a=%08x b=%08x\n",stage,(unsigned)a,(unsigned)b);
 SceUID f=ksceIoOpen("ur0:data/vt-wake-loader-v3bg17.log",SCE_O_WRONLY|SCE_O_CREAT|SCE_O_APPEND,0600);
 if(f>=0){if(n>0&&n<(int)sizeof msg)ksceIoWrite(f,msg,n);ksceIoClose(f);}
}
static int reporter_present(SceUID pid){
 SceSize count=256;int rc=ksceKernelGetModuleList(pid,0x7fffffff,1,modules,&count);
 if(rc<0||count>256)return -1;
 for(SceSize i=0;i<count;i++){
  SceKernelModuleInfo info={0};info.size=sizeof info;
  if(ksceKernelGetModuleInfo(pid,modules[i],&info)<0)return -1;
  if(!memcmp(info.module_name,"VitaTailnetWakeReporter",24))return 1;
 }
 return 0;
}
static int reporter_loader(SceSize n,void *arg);

static int sysevent(int resume,int event,void *args,void *opt){
 (void)args;(void)opt;
 uint32_t old=__atomic_load_n(&latch,__ATOMIC_ACQUIRE),next;
 do{next=el_next(old,resume,(unsigned)event);if(next==old)return 0;}
 while(!__atomic_compare_exchange_n(&latch,&old,next,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE));
 return 0;
}
static uint32_t current(void){return __atomic_load_n(&latch,__ATOMIC_ACQUIRE);}
/* Lock-free snapshots; a later event can invalidate a prior admission.
 * These are boundary checks, not a claim that an already-entered
 * firmware call can be interrupted safely. */
unsigned vt_sleep_event(void){return current();}
int vt_sleep_inspect(void){
 uint32_t e=current();return sa_can_inspect(e,__atomic_load_n(&ready_word,__ATOMIC_ACQUIRE))&&e==current();
}
int vt_sleep_live(void){
 uint32_t e=current();return sa_access(e,__atomic_load_n(&ready_word,__ATOMIC_ACQUIRE),__atomic_load_n(&owner_word,__ATOMIC_ACQUIRE))==SA_SAME&&e==current();
}
/* Fresh authenticated SceShell polls prove the reporter thread is
 * running, not that Wi-Fi or the virtual interface is ready. */
static int reporter_fresh(void){
 uint32_t last=__atomic_load_n(&reporter_tick,__ATOMIC_ACQUIRE);
 return rh_fresh(rh_tick(ksceKernelGetSystemTimeWide()),last);
}
int vt_sleep_start_allowed(void){return reporter_fresh()&&vt_sleep_inspect();}
int vt_sleep_claim(void){
 if(!vt_sleep_start_allowed())return 0;
 uint32_t e=current();if(!sa_can_inspect(e,__atomic_load_n(&ready_word,__ATOMIC_ACQUIRE))||e!=current())return 0;
 __atomic_store_n(&owner_word,e,__ATOMIC_RELEASE);return e==current();
}
static int shell(void){
 SceUID p=ksceKernelGetProcessId(),t=ksceKernelGetThreadId();
 SceKernelThreadInfo i={.size=sizeof i};
 return p>0&&p==ksceKernelSysrootGetShellPid()&&t>0&&
  !ksceKernelGetThreadInfo(t,&i)&&i.processId==p&&!memcmp(i.name,"vt_wake_ready",14);
}
static int ui(void){
 SceUID p=ksceKernelGetProcessId();char title[32]={0};
 return p>0&&ksceKernelGetThreadId()==ksceKernelGetProcessMainThread(p)&&
  ksceKernelSysrootGetProcessTitleId(p,title,sizeof title)>=0&&!memcmp(title,"VTBG00003",10);
}
int vtWakePoll(void){
 int k;ENTER_SYSCALL(k);int r=-EACCES;
 __atomic_add_fetch(&poll_calls,1,__ATOMIC_RELAXED);
 if(shell()){
  __atomic_store_n(&reporter_tick,rh_tick(ksceKernelGetSystemTimeWide()),__ATOMIC_RELEASE);
  r=(int)current();
 }else __atomic_add_fetch(&poll_reject,1,__ATOMIC_RELAXED);
 EXIT_SYSCALL(k);return r;
}
/* Observe fixed scalar values only. IP/gateway are used internally for
 * stable comparison, never exported. Flags describe observed interfaces,
 * not authorization. Discard a report across any event generation. */
static int refresh_live(uint32_t w){
 uint32_t word=__atomic_load_n(&refresh_word,__ATOMIC_ACQUIRE);
 uint32_t tick=__atomic_load_n(&refresh_tick,__ATOMIC_ACQUIRE);
 return srq_live(w,word,rh_tick(ksceKernelGetSystemTimeWide()),tick)&&w==current();
}
int vtWakeSampleNeeded(uint32_t word){
 int k;ENTER_SYSCALL(k);int rc=shell()?refresh_live(word):-EACCES;EXIT_SYSCALL(k);return rc;
}
/* Internal worker-only request, no network call or lock held during wait. */
uint32_t vt_sleep_refresh_begin(void){
 if(!reporter_fresh()||!vt_sleep_inspect()||__atomic_exchange_n(&busy,1,__ATOMIC_ACQ_REL))return 0;
 uint32_t w=current(),owner=__atomic_load_n(&owner_word,__ATOMIC_ACQUIRE);
 int ok=(w&3u)==EL_WAKE&&w>owner&&w==observed&&w==__atomic_load_n(&ready_word,__ATOMIC_ACQUIRE)&&w==current();
 if(ok){__atomic_store_n(&refresh_tick,rh_tick(ksceKernelGetSystemTimeWide()),__ATOMIC_RELEASE);__atomic_store_n(&refresh_word,w,__ATOMIC_RELEASE);}
 __atomic_store_n(&busy,0,__ATOMIC_RELEASE);return ok?w:0;
}
void vt_sleep_refresh_end(uint32_t w){if(w)(void)__atomic_compare_exchange_n(&refresh_word,&w,0,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);}
int vtWakeReportV2(const void *u,unsigned n){
 int k;ENTER_SYSCALL(k);int rc=-EACCES;
 WakeReportV2 sample={0};
 if(shell()&&u&&n==sizeof sample&&!ksceKernelMemcpyUserToKernel(&sample,u,sizeof sample)){
  uint32_t word=sample.word,ip=sample.ip,gw=sample.gw,iface=sample.iface,flags=sample.flags;int state=sample.state;
  if((word&3u)!=EL_WAKE||word!=current()){EXIT_SYSCALL(k);return -ESTALE;}
  rc=-EBUSY;
  if(!__atomic_exchange_n(&busy,1,__ATOMIC_ACQ_REL)){
   uint64_t now=ksceKernelGetSystemTimeWide()/1000u;
   if(word!=observed){
    model=(WakeReady){.generation=(word>>2),.phase=WR_QUIET};wr_resume(&model,now);
    observed=word;flags_at=0;memset(fields,0,sizeof fields);
   }
   if(word==current()){
    if(model.phase==WR_INSPECT){
     if(refresh_live(word)){
      flags_at=0;
      fields[0]=(uint32_t)state;fields[1]=flags;fields[4]=iface;fields[5]++;
      if(srq_match(state,ip,gw,iface,model.ip,model.gw,model.iface,flags)&&word==current())flags_at=now;
     }
     rc=word==current()?WR_CHECK:-ESTALE;
     __atomic_store_n(&busy,0,__ATOMIC_RELEASE);EXIT_SYSCALL(k);return rc;
    }
    unsigned res=wr_report(&model,word>>2,now,state==3,ip,gw,iface);
    fields[0]=(uint32_t)state;fields[1]=flags;fields[2]=model.phase;
    fields[3]=model.samples;fields[4]=iface;fields[5]++;
    if(res==WR_CHECK&&word==current()){
     flags_at=now;__atomic_store_n(&ready_word,word,__ATOMIC_RELEASE);
    }
    rc=word==current()?(int)res:-ESTALE;
   }else rc=-ESTALE;
   __atomic_store_n(&busy,0,__ATOMIC_RELEASE);
  }
 }
 EXIT_SYSCALL(k);return rc;
}
/* Diagnostic reader for existing Tailnet console title only. Fields are
 * generation-bound; stale observations cannot be mistaken for ready. */
/* Internal only. No exported rearm authority. Snapshot must be fresh,
 * generation-bound and different from the original live owner. */
int vt_sleep_relink_sample(uint32_t *word,uint32_t *owner,uint32_t *flags){
 if(!word||!owner||!flags||!reporter_fresh()||!vt_sleep_inspect())return 0;
 if(__atomic_exchange_n(&busy,1,__ATOMIC_ACQ_REL))return 0;
 uint32_t w=current(),o=__atomic_load_n(&owner_word,__ATOMIC_ACQUIRE),f=fields[1];
 int ok=(w&3u)==EL_WAKE&&w>o&&w==observed&&w==__atomic_load_n(&ready_word,__ATOMIC_ACQUIRE)&&
  refresh_live(w)&&fields[0]==3&&fields[2]==WR_INSPECT&&fields[4]&&wl_fresh(ksceKernelGetSystemTimeWide()/1000u,flags_at)&&
  (f>>16)!=0xffffu&&((f>>16)&0x41u)==0x41u&&wl_flags(f&0xffffu)&&w==current();
 if(ok){*word=w;*owner=o;*flags=f&0xffffu;}
 __atomic_store_n(&busy,0,__ATOMIC_RELEASE);return ok;
}
int vtWakeRead(unsigned field){
 int k;ENTER_SYSCALL(k);int rc=-EACCES;
 if(ui()&&field<=6){
  rc=-EBUSY;
  if(!__atomic_exchange_n(&busy,1,__ATOMIC_ACQ_REL)){
   uint32_t word=current();
   rc=field==0?(int)word:word==observed?(int)fields[field-1]:-ESTALE;
   if(word!=current())rc=-ESTALE;
   __atomic_store_n(&busy,0,__ATOMIC_RELEASE);
  }
 }
 EXIT_SYSCALL(k);return rc;
}
int vtWakeGate(void){
 int k;ENTER_SYSCALL(k);int r=-EACCES;
 SceUID p=ksceKernelGetProcessId();char title[32]={0};
 if(p>0&&ksceKernelGetThreadId()==ksceKernelGetProcessMainThread(p)&&
    ksceKernelSysrootGetProcessTitleId(p,title,sizeof title)>=0&&
    (!memcmp(title,"VTBG00003",10)||!memcmp(title,"VTBG00004",10))){
  uint32_t e=current();r=vt_sleep_inspect()&&e==current()?(int)e:-EAGAIN;
  /* Reject startup before any user-side network initialization.
   * Do not make post-wake cleanup depend on reporter heartbeat. */
  if(r==0&&!reporter_fresh())r=-ENODEV;
 }
 EXIT_SYSCALL(k);return r;
}
/* Read-only admission for background child worker threads. No new
 * ownership, retirement, or network authority is granted here. */
int vtWakeIoGate(void){
 int k;ENTER_SYSCALL(k);int r=-EACCES;
 SceUID p=ksceKernelGetProcessId();char title[32]={0};
 if(p>0&&ksceKernelSysrootGetProcessTitleId(p,title,sizeof title)>=0&&
    !memcmp(title,"VTBG00004",10)){
  uint32_t e=current();r=vt_sleep_inspect()&&e==current()?(int)e:-EAGAIN;
 }
 EXIT_SYSCALL(k);return r;
}
static int reporter_loader(SceSize n,void *arg){
 (void)n;(void)arg;SceUID last=-1;unsigned stable=0;
 for(unsigned i=0;i<60;i++){
  ksceKernelDelayThread(1000000);
  SceUID pid=ksceKernelSysrootGetShellPid();
  if(pid<=0||pid!=last){last=pid;stable=0;continue;}
  if(++stable<5)continue;
  int present=reporter_present(pid);loader_log(1,present,pid);
  if(present==0&&!reporter_fresh()){
   loader_status=-1;
   loader_rc=ksceKernelLoadStartModuleForPid(pid,"ur0:tai/vt-tailnet-wake-v3bg17.suprx",0,0,0,0,&loader_status);
   loader_log(2,loader_rc,loader_status);
  }
  ksceKernelDelayThread(3000000);
  loader_log(3,(int)__atomic_load_n(&poll_calls,__ATOMIC_RELAXED),(int)__atomic_load_n(&poll_reject,__ATOMIC_RELAXED));
  loader_log(4,reporter_fresh(),(int)__atomic_load_n(&reporter_tick,__ATOMIC_ACQUIRE));
  return 0;
 }
 loader_log(5,-1,0);return 0;
}
int module_start(SceSize n,const void *arg){
#ifdef VT_INTEGRATED_CORE
 extern int vt_old_module_start(SceSize,const void *);
 int base=vt_old_module_start(n,arg);if(base!=SCE_KERNEL_START_SUCCESS)return base;
#endif
 (void)n;(void)arg;int r=ksceKernelRegisterSysEventHandler("vt_wake_observe",sysevent,0);
 if(r<0)return r;
 SceUID t=ksceKernelCreateThread("vt_wake_loader",reporter_loader,0x60,0x4000,0,0,0);
 if(t<0)loader_log(6,t,0);
 else {int s=ksceKernelStartThread(t,0,0);if(s<0){loader_log(6,t,s);ksceKernelDeleteThread(t);}}
 return SCE_KERNEL_START_SUCCESS;
}
int module_stop(SceSize n,const void *arg){(void)n;(void)arg;return SCE_KERNEL_STOP_CANCEL;}
