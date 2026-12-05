#include "pin.h"
#include <psp2kern/kernel/processmgr.h>
#include <psp2kern/kernel/sysmem/uid_guid.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/proc_event.h>
#include <string.h>
extern int ksceKernelSysrootGetProcessTitleId(SceUID,char *,SceSize);
static Pin pin;static SceUID events=-1;static uint32_t expected,attempted,exit_seen;
static void event(SceUID pid){if(pid>0&&(uint32_t)pid==__atomic_load_n(&expected,__ATOMIC_ACQUIRE)){__atomic_store_n(&exit_seen,1,__ATOMIC_RELEASE);pin_event(&pin,(uint32_t)pid);}}
static int create(SceUID p,SceProcEventInvokeParam2 *a,int x){(void)a;(void)x;event(p);return 0;}
static int exit_cb(SceUID p,SceProcEventInvokeParam1 *a,int x){(void)a;(void)x;event(p);return 0;}
static const SceProcEventHandler handlers={.size=sizeof handlers,.create=create,.exit=exit_cb,.kill=exit_cb};
static int refer(void *ctx,uint32_t pid,uintptr_t *out){(void)ctx;*out=0;SceClass *cls=ksceKernelGetUIDProcessClass();if(!cls)return EIO;SceObjectBase *o=NULL;int rc=ksceGUIDReferObjectWithClass((SceUID)pid,cls,&o);if(rc<0)return EIO;*out=(uintptr_t)o;return 0;}
static int release(void *ctx,uint32_t pid){(void)ctx;return ksceGUIDReleaseObject((SceUID)pid)==0?0:EIO;}
static int observe(void *ctx,uint32_t pid,uint32_t *thread){(void)ctx;char title[32]={0};*thread=0;if(ksceKernelSysrootGetProcessTitleId((SceUID)pid,title,sizeof title)<0||memcmp(title,"VTNM00002",10))return EACCES;SceUID t=ksceKernelGetProcessMainThread((SceUID)pid);if(t<=0)return EACCES;*thread=(uint32_t)t;return 0;}
/* Must run in the observed launcher's main-thread syscall context before
 * starting the worker. No user-supplied PID, object pointer or class. */
int vpin_open_current(void){if(__atomic_exchange_n(&attempted,1,__ATOMIC_ACQ_REL))return EBUSY;SceUID pid=ksceKernelGetProcessId(),t=ksceKernelGetThreadId();uint32_t mt=0;if(pid<=0||t<=0||observe(NULL,pid,&mt)||mt!=(uint32_t)t)return EACCES;__atomic_store_n(&expected,pid,__ATOMIC_RELEASE);events=ksceKernelRegisterProcEventHandler("vt41_pin",&handlers,0);if(events<0)return EIO;PinOps o={NULL,refer,release,observe};int rc=pin_open(&pin,&o,pid,t);if(!rc&&__atomic_load_n(&exit_seen,__ATOMIC_ACQUIRE)){(void)pin_close(&pin);rc=ESTALE;}return rc;}
int vpin_check(uint32_t pid){if(__atomic_load_n(&exit_seen,__ATOMIC_ACQUIRE))return ESTALE;int rc=pin_check(&pin,pid);return rc?rc:__atomic_load_n(&exit_seen,__ATOMIC_ACQUIRE)?ESTALE:0;}
/* Trusted worker after final stop. Keep callback resident, never rearm. */
int vpin_close(void){return pin_close(&pin);}
