#include <psp2/kernel/threadmgr.h>
#include <psp2/kernel/error.h>
#include "../../resident-resume/transport_epoch.h"
static TxEpoch model;
static unsigned busy;
static void lock(void){while(__atomic_exchange_n(&busy,1,__ATOMIC_ACQUIRE))sceKernelDelayThread(1000);}
static void unlock(void){__atomic_store_n(&busy,0,__ATOMIC_RELEASE);}
extern int vtWakeIoGate(void);
int vt_thread_publish(int g){
 lock();int main=sceKernelGetThreadId();int ok=0;
 if(g>=0&&g==vtWakeIoGate()&&(!model.main||model.main==main)&&(!model.main||g>=model.wake)){
  for(int i=0;i<TXE_CAP;i++)if(model.slots[i].id){
   SceKernelThreadInfo info={.size=sizeof info};int rc=sceKernelGetThreadInfo(model.slots[i].id,&info);
   /* Missing UID only; live and ambiguous observations are retained. */
   if((unsigned)rc==(unsigned)SCE_KERNEL_ERROR_UNKNOWN_THREAD_ID)txe_deleted(&model,model.slots[i].id);
  }
  ok=txe_publish(&model,main,g);
 }
 unlock();return ok;
}
int vt_thread_admit(int cleanup){lock();int rc=txe_admit(&model,sceKernelGetThreadId(),vtWakeIoGate(),cleanup);unlock();return rc;}
extern __typeof__(sceKernelCreateThread) __real_sceKernelCreateThread;
extern __typeof__(sceKernelDeleteThread) __real_sceKernelDeleteThread;
SceUID __wrap_sceKernelCreateThread(const char *n,SceKernelThreadEntry e,int p,SceSize z,SceUInt a,int c,const SceKernelThreadOptParam *o){
 lock();int creator=sceKernelGetThreadId();SceUID id=(SceUID)SCE_KERNEL_ERROR_NO_MEMORY;
 if(txe_slot(&model)>=0&&(!model.main||txe_current(&model,creator))){
  id=__real_sceKernelCreateThread(n,e,p,z,a,c,o);
  if(id>0&&!txe_add(&model,creator,id)){int rc=__real_sceKernelDeleteThread(id);id=rc<0?rc:(SceUID)SCE_KERNEL_ERROR_NO_MEMORY;}
 }
 unlock();return id;
}
int __wrap_sceKernelDeleteThread(SceUID id){
 lock();int i=txe_find(&model,id);int r=(int)SCE_KERNEL_ERROR_UNKNOWN_THREAD_ID;
 /* A stale CPU worker cannot delete a later incarnation's worker. */
 if(!model.main||txe_current(&model,sceKernelGetThreadId())||(i>=0&&model.slots[i].serial!=model.serial)){
  r=__real_sceKernelDeleteThread(id);if(r>=0)txe_deleted(&model,id);
 }
 unlock();return r;
}
