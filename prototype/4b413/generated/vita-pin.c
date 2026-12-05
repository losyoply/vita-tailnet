#include "owner_title.h"
#include "pin.h"
#include "epoch_gate.h"
#include "resident_recycle.h"
#include <psp2kern/kernel/processmgr.h>
#include <psp2kern/kernel/sysmem/uid_guid.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/proc_event.h>
#include <string.h>
extern int ksceKernelSysrootGetProcessTitleId(SceUID,char *,SceSize);
static RetireGate admission;static Pin pin;static int retired,retire_rc;static SceUID events=-1;static uint32_t expected,attempted,exit_seen,death_seen;
static void event(SceUID pid,int death){uint32_t e=rg_epoch(&admission);if(!rg_enter_at(&admission,e))return;
 if(pid>0&&(uint32_t)pid==__atomic_load_n(&expected,__ATOMIC_ACQUIRE)){if(death)__atomic_store_n(&death_seen,1,__ATOMIC_RELEASE);__atomic_store_n(&exit_seen,1,__ATOMIC_RELEASE);pin_event(&pin,(uint32_t)pid);}
 (void)rg_leave_at(&admission,e);
}
static int create(SceUID p,SceProcEventInvokeParam2 *a,int x){(void)a;(void)x;event(p,0);return 0;}
static int exit_cb(SceUID p,SceProcEventInvokeParam1 *a,int x){(void)a;(void)x;event(p,1);return 0;}
static const SceProcEventHandler handlers={.size=sizeof handlers,.create=create,.exit=exit_cb,.kill=exit_cb};
static int refer(void *ctx,uint32_t pid,uintptr_t *out){(void)ctx;*out=0;SceClass *cls=ksceKernelGetUIDProcessClass();if(!cls)return EIO;SceObjectBase *o=NULL;int rc=ksceGUIDReferObjectWithClass((SceUID)pid,cls,&o);if(rc<0)return EIO;*out=(uintptr_t)o;return 0;}
static int release(void *ctx,uint32_t pid){(void)ctx;return ksceGUIDReleaseObject((SceUID)pid)==0?0:EIO;}
static int observe(void *ctx,uint32_t pid,uint32_t *thread){(void)ctx;char title[32]={0};*thread=0;if(ksceKernelSysrootGetProcessTitleId((SceUID)pid,title,sizeof title)<0||!vt_owner_title(title))return EACCES;SceUID t=ksceKernelGetProcessMainThread((SceUID)pid);if(t<=0)return EACCES;*thread=(uint32_t)t;return 0;}
/* Must run in the observed launcher's main-thread syscall context before
 * starting the worker. No user-supplied PID, object pointer or class. */
int vpin_open_current(void){if(__atomic_exchange_n(&attempted,1,__ATOMIC_ACQ_REL))return EBUSY;SceUID pid=ksceKernelGetProcessId(),t=ksceKernelGetThreadId();uint32_t mt=0;if(pid<=0||t<=0||observe(NULL,pid,&mt)||mt!=(uint32_t)t)return EACCES;__atomic_store_n(&expected,pid,__ATOMIC_RELEASE);events=ksceKernelRegisterProcEventHandler("vt41_pin",&handlers,0);if(events<0)return EIO;PinOps o={NULL,refer,release,observe};int rc=pin_open(&pin,&o,pid,t);if(!rc&&__atomic_load_n(&exit_seen,__ATOMIC_ACQUIRE)){(void)pin_close(&pin);rc=ESTALE;}return rc;}
int vpin_check(uint32_t pid){if(!rg_enter(&admission))return ESTALE;int rc=__atomic_load_n(&exit_seen,__ATOMIC_ACQUIRE)?ESTALE:pin_check(&pin,pid);if(!rc&&__atomic_load_n(&exit_seen,__ATOMIC_ACQUIRE))rc=ESTALE;rg_leave(&admission);return rc;}
/* Only final worker or failed-start owner. No more admissions. */
/* A new process pin is independent of the retained network driver. */
int vpin_recycle(const VSession *s,const WorkerJoin *j){
 if(!retired||retire_rc||events>=0||__atomic_load_n(&expected,__ATOMIC_ACQUIRE))return ESTALE;
 uint32_t e=rg_epoch(&admission);
 int rc=recycle_pin(&pin,&admission,s,j);if(rc)return rc;
 retired=retire_rc=0;__atomic_store_n(&attempted,0,__ATOMIC_RELEASE);__atomic_store_n(&exit_seen,0,__ATOMIC_RELEASE);__atomic_store_n(&death_seen,0,__ATOMIC_RELEASE);
 return rg_reopen(&admission,e)?0:ESTALE;
}
int vpin_close(void){
 if(retired)return retire_rc;
 rg_seal(&admission);__atomic_store_n(&expected,0,__ATOMIC_RELEASE);
 for(unsigned i=0;i<2000&&!rg_drained(&admission);i++)ksceKernelDelayThread(1000);
 if(!rg_drained(&admission))return EBUSY;
 retired=1;
 if(events>=0){int rc=ksceKernelUnregisterProcEventHandler(events);if(rc<0)retire_rc=EIO;else events=-1;}
 if(!retire_rc&&pin_close(&pin))retire_rc=EIO;
 return retire_rc;
}

/* Distinct from pin_check failure: an actual OS exit/kill event. */
int vpin_exit_observed(void){return __atomic_load_n(&death_seen,__ATOMIC_ACQUIRE)!=0;}

/* Separate one-shot recovery pin. Never reuse the retired data-owner pin.
 * On ambiguous interruption the session remains quarantined. */
#include "status.h"
static Pin recovery_pin;static SceUID recovery_events=-1;
static uint32_t recovery_expected;
static int recovery_event(SceUID p,SceProcEventInvokeParam1 *a,int x){(void)a;(void)x;if((uint32_t)p==__atomic_load_n(&recovery_expected,__ATOMIC_ACQUIRE))pin_event(&recovery_pin,p);return 0;}
static int recovery_create(SceUID p,SceProcEventInvokeParam2 *a,int x){(void)a;(void)x;if((uint32_t)p==__atomic_load_n(&recovery_expected,__ATOMIC_ACQUIRE))pin_event(&recovery_pin,p);return 0;}
static const SceProcEventHandler recovery_handlers={.size=sizeof recovery_handlers,.create=recovery_create,.exit=recovery_event,.kill=recovery_event};
static int recovery_observe(void *ctx,uint32_t pid,uint32_t *thread){(void)ctx;char title[32]={0};*thread=0;if(ksceKernelSysrootGetProcessTitleId((SceUID)pid,title,sizeof title)<0||!bs_ui_title(title))return EACCES;SceUID t=ksceKernelGetProcessMainThread((SceUID)pid);if(t<=0)return EACCES;*thread=t;return 0;}
int vpin_recovery_check(void){return ksceKernelGetThreadId()==(SceUID)recovery_pin.thread&&!pin_check(&recovery_pin,ksceKernelGetProcessId());}
int vpin_recovery_open(void){SceUID p=ksceKernelGetProcessId(),t=ksceKernelGetThreadId();uint32_t mt=0;if(recovery_events>=0||recovery_pin.attempted||p<=0||t<=0||recovery_observe(NULL,p,&mt)||mt!=(uint32_t)t)return EACCES;
 __atomic_store_n(&recovery_expected,p,__ATOMIC_RELEASE);recovery_events=ksceKernelRegisterProcEventHandler("vt_recovery_pin",&recovery_handlers,0);if(recovery_events<0)return EIO;
 PinOps o={NULL,refer,release,recovery_observe};return pin_open(&recovery_pin,&o,p,t);}
int vpin_recovery_close(void){if(recovery_events<0)return ESTALE;__atomic_store_n(&recovery_expected,0,__ATOMIC_RELEASE);if(ksceKernelUnregisterProcEventHandler(recovery_events)<0)return EIO;recovery_events=-1;return pin_close(&recovery_pin);}
