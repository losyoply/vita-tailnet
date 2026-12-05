"""4b40e build-only transport registry; no kernel grant or data commit."""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b40d';p=r/'4b40e';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
(p/'thread_wrap.c').write_text('''#include <psp2/kernel/threadmgr.h>
#include <psp2/kernel/error.h>
#include "../resident-resume/transport_epoch.h"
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
''')
f=p/'io_wrap.c'
edit(f,'''extern int vtWakeIoGate(void);
static int generation=-1;
extern int vt_thread_publish(int),vt_thread_known(void);
int vt_io_generation(int g){if(!vt_thread_publish(g))return 0;__atomic_store_n(&generation,g,__ATOMIC_RELEASE);return 1;}''','''extern int vt_thread_publish(int),vt_thread_admit(int);
int vt_io_generation(int g){return vt_thread_publish(g);}''')
edit(f,'''  if(!vt_thread_known())return 0;
  int g=vtWakeIoGate();
  int d=io_admit(g,__atomic_load_n(&generation,__ATOMIC_ACQUIRE),cleanup);''','''  int d=vt_thread_admit(cleanup);''')
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b40d','4b40e'))
print('TRANSPORT_EPOCH_CANDIDATE_GENERATED')
