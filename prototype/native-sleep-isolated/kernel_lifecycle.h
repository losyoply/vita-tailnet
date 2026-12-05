#include <psp2kern/kernel/suspend.h>
#include <psp2kern/kernel/cpu.h>
#include <psp2kern/kernel/processmgr.h>
#include <psp2kern/kernel/sysroot.h>
#include <string.h>
#include "probe.h"
static uint32_t np_latch,np_epoch;
static uint32_t np_kernel_event(void){return __atomic_load_n(&np_latch,__ATOMIC_ACQUIRE);}
static int np_kernel_io(void){return np_kernel_event()==np_epoch;}
static void np_kernel_set_epoch(uint32_t e){np_epoch=e;}
static int np_callback(int resume,int event,void *args,void *opt){
 (void)args;(void)opt;uint32_t old=np_kernel_event(),next;
 do {next=np_event(old,resume,(unsigned)event);if(next==old)return 0;}
 while(!__atomic_compare_exchange_n(&np_latch,&old,next,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE));return 0;
}
static int np_register(void){return ksceKernelRegisterSysEventHandler("vt_native_sleep63",np_callback,0);}
#ifdef NP_EXISTING_DIAG_SLOT
#define NP_TITLE "VTDI00041"
#else
#define NP_TITLE "VTDI00063"
#endif
int vtNativeSleepEvent(void){
 int s,r=-1;ENTER_SYSCALL(s);char title[32]={0};SceUID pid=ksceKernelGetProcessId();
 if(pid>0&&ksceKernelSysrootGetProcessTitleId(pid,title,sizeof title)>=0&&!memcmp(title,NP_TITLE,10))r=(int)np_kernel_event();
 EXIT_SYSCALL(s);return r;
}
