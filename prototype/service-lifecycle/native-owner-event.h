#ifndef VT_NATIVE_OWNER_EVENT_H
#define VT_NATIVE_OWNER_EVENT_H
/* Observe the OS lifecycle without retaining a process object across AppMgr
 * teardown. Exit/kill alone is not proof that the PID is gone; recovery
 * must additionally observe INVALID_PID. A matching create event poisons
 * the old incarnation, so a recycled PID can never satisfy recovery. */
#ifndef VT_NATIVE_OWNER_EVENT_TEST
#include <psp2kern/kernel/proc_event.h>
#endif
static unsigned sl_owner_pid,sl_owner_dead,sl_owner_tid,sl_owner_reused;
static int sl_owner_bound,sl_owner_poison;
static SceUID sl_events=-1;
static int sl_exit(SceUID p,SceProcEventInvokeParam1 *a,int x){(void)a;(void)x;
 if(p>0&&(unsigned)p==__atomic_load_n(&sl_owner_pid,__ATOMIC_ACQUIRE))__atomic_store_n(&sl_owner_dead,(unsigned)p,__ATOMIC_RELEASE);
 return 0;}
static int sl_create(SceUID p,SceProcEventInvokeParam2 *a,int x){(void)a;(void)x;
 if(p>0&&(unsigned)p==__atomic_load_n(&sl_owner_pid,__ATOMIC_ACQUIRE))__atomic_store_n(&sl_owner_reused,(unsigned)p,__ATOMIC_RELEASE);
 return 0;}
static const SceProcEventHandler sl_handlers={.size=sizeof sl_handlers,.create=sl_create,.exit=sl_exit,.kill=sl_exit};
static int sl_register(void){if(sl_events>=0)return sl_events;sl_events=ksceKernelRegisterProcEventHandler("vt_native_owner",&sl_handlers,0);return sl_events;}
static int sl_reused(void){return __atomic_load_n(&sl_owner_reused,__ATOMIC_ACQUIRE)!=0;}
static int sl_dead(void){return __atomic_load_n(&sl_owner_dead,__ATOMIC_ACQUIRE)!=0||sl_reused();}
/* Caller has already checked the actual current PID, title and main TID.
 * Publish only the identity; the OS remains free to destroy the process. */
static int sl_bind(unsigned p){
 if(!p||sl_dead()||sl_owner_poison||sl_register()<0)return 0;
 unsigned old=__atomic_load_n(&sl_owner_pid,__ATOMIC_ACQUIRE);
 if(old)return old==p&&sl_owner_tid==(unsigned)ksceKernelGetThreadId()&&sl_owner_bound&&!sl_dead();
 SceUID t=ksceKernelGetThreadId();if(t<=0||sl_owner_bound)return 0;
 sl_owner_tid=(unsigned)t;sl_owner_bound=1;
 __atomic_store_n(&sl_owner_pid,p,__ATOMIC_RELEASE);
 return !sl_dead();
}
/* Called only after independent exit/INVALID_PID and parked-route proof.
 * No process ref to release, and never call unregister in a callback. */
static int sl_release_owner(unsigned p,unsigned t){
 if(!p||p!=__atomic_load_n(&sl_owner_pid,__ATOMIC_ACQUIRE)||t!=sl_owner_tid||!sl_owner_bound||__atomic_load_n(&sl_owner_dead,__ATOMIC_ACQUIRE)!=p||sl_reused()||sl_events<0||sl_owner_poison)return 0;
 if(ksceKernelUnregisterProcEventHandler(sl_events)<0)return 0;
 sl_events=-1;
 if(sl_reused()){sl_owner_poison=1;return 0;}
 sl_owner_bound=0;sl_owner_tid=0;__atomic_store_n(&sl_owner_pid,0,__ATOMIC_RELEASE);__atomic_store_n(&sl_owner_dead,0,__ATOMIC_RELEASE);return 1;
}
#endif
