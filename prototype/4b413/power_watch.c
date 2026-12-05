#include <stdint.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/power.h>
#include <psp2/rtc.h>
#include "resume_gate.h"
/* Callback thread owns all monitor state; atomic event counter and stage
 * are read by the existing native-session owner. No route calls, no
 * transport callbacks, no power locks, no force-kill or socket close. */
static unsigned changes,flags,stage,progress,report_seq,ready,quit;
static SceUID thread=-1;
static int power_cb(SceUID id,int count,int arg,void *common){
 (void)id;(void)count;(void)common;
 unsigned f=(unsigned)arg&(SCE_POWER_CB_SYSTEM_SUSPEND|SCE_POWER_CB_SYSTEM_RESUMING|SCE_POWER_CB_SYSTEM_RESUME);
 if(f){__atomic_store_n(&flags,f,__ATOMIC_RELEASE);__atomic_add_fetch(&changes,1,__ATOMIC_ACQ_REL);}
 return 0;
}
unsigned vt_resume_generation(void){return __atomic_load_n(&changes,__ATOMIC_ACQUIRE);}
void vt_resume_stage(unsigned n){__atomic_store_n(&stage,n,__ATOMIC_RELEASE);__atomic_add_fetch(&progress,1,__ATOMIC_RELAXED);}
/* Diagnostics from this thread use a separate datagram sequence and
 * socket owned only by the monitor, never the main thread's exit ring. */
extern void vt_power_observe(unsigned,unsigned,unsigned,unsigned);
static int monitor(SceSize n,void *p){
 (void)n;(void)p;
 int cb=sceKernelCreateCallback("vt_power_event",0,power_cb,0);
 int rc=cb<0?cb:scePowerRegisterCallback(cb);
 __atomic_store_n(&ready,1,__ATOMIC_RELEASE);
 ResumeClock clock={0};unsigned last=0,laststage=0;uint64_t lastat=0;
 vt_power_observe(++report_seq,106,(unsigned)rc,0);
 while(!__atomic_load_n(&quit,__ATOMIC_ACQUIRE)){
  sceKernelDelayThreadCB(100000);
  SceRtcTick tick={0};int rtc=sceRtcGetCurrentTick(&tick);
  uint64_t now=sceKernelGetSystemTimeWide();
  unsigned gap=resume_sample(&clock,tick.tick,now,rtc>=0);
  if(gap){__atomic_store_n(&flags,0x10000000u|gap,__ATOMIC_RELEASE);__atomic_add_fetch(&changes,1,__ATOMIC_ACQ_REL);}
  unsigned gen=vt_resume_generation(),at=__atomic_load_n(&stage,__ATOMIC_ACQUIRE);
  if(gen!=last){vt_power_observe(++report_seq,107,__atomic_load_n(&flags,__ATOMIC_ACQUIRE),at);vt_power_observe(++report_seq,109,at,gen);last=gen;}
  if(now<lastat||now-lastat>=5000000ULL||(at!=laststage&&gen&&now-lastat>=1000000ULL)){
   vt_power_observe(++report_seq,108,at,gen);vt_power_observe(++report_seq,112,__atomic_load_n(&progress,__ATOMIC_RELAXED),at);lastat=now;laststage=at;
  }
 }
 if(rc>=0)(void)scePowerUnregisterCallback(cb);
 if(cb>=0)(void)sceKernelDeleteCallback(cb);
 return 0;
}
int vt_power_start(void){
 thread=sceKernelCreateThread("vt_power_watch",monitor,0x70,0x4000,0,0,0);
 if(thread<0)return thread;
 int rc=sceKernelStartThread(thread,0,0);
 if(rc<0){sceKernelDeleteThread(thread);thread=-1;return rc;}
 for(unsigned i=0;i<20&&!__atomic_load_n(&ready,__ATOMIC_ACQUIRE);i++)sceKernelDelayThread(50000);
 return 0;
}
void vt_power_stop(void){
 if(thread<0)return;
 __atomic_store_n(&quit,1,__ATOMIC_RELEASE);
 /* Never block normal process teardown indefinitely waiting for a
  * diagnostic thread. It owns no native driver or transport state. */
 unsigned timeout=2000000;int result=0;
 if(sceKernelWaitThreadEnd(thread,&result,&timeout)>=0){sceKernelDeleteThread(thread);thread=-1;}
}
