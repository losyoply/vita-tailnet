#include "fault.h"
#include "vita-life.h"
#include <psp2kern/kernel/cpu.h>
#include <psp2kern/kernel/sysmem.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/threadmgr/misc.h>
#include <psp2kern/kernel/processmgr.h>
#include <psp2kern/kernel/proc_event.h>
#include <psp2kern/kernel/modulemgr.h>
extern int ksceKernelSysrootGetProcessTitleId(SceUID,char *,SceSize);
static MultiLife life;
static SceUID mutex=-1,events=-1;
static uint32_t enabled,poison,attempted,expected_pid,early_exit;
static uint64_t now_ms(void){return (uint64_t)ksceKernelGetSystemTimeWide()/1000u;}
static CHIdentity observe(SceUID p,int caller){CHIdentity i={0};char title[32]={0};if(p<=0||ksceKernelSysrootGetProcessTitleId(p,title,sizeof title)<0||memcmp(title,"VTNM00002",10))return i;SceUID t=ksceKernelGetProcessMainThread(p);if(t<=0||(caller&&ksceKernelGetThreadId()!=t))return i;i.pid=(uint32_t)p;i.thread=(uint32_t)t;i.title_ok=1;return i;}
static CHIdentity observed(void){return observe((SceUID)__atomic_load_n(&expected_pid,__ATOMIC_ACQUIRE),0);}
static int available(void){return __atomic_load_n(&enabled,__ATOMIC_ACQUIRE)&&!__atomic_load_n(&poison,__ATOMIC_ACQUIRE);}
int vl_stopped(void){return !available()||ml_stopped(&life)||__atomic_load_n(&early_exit,__ATOMIC_ACQUIRE);}
static int take_lock(void){return mutex>=0&&ksceKernelTryLockMutex(mutex,1)==0;}
static int finish(int rc){if(ksceKernelUnlockMutex(mutex,1)!=0){__atomic_store_n(&poison,1,__ATOMIC_RELEASE);__atomic_store_n(&enabled,0,__ATOMIC_RELEASE);__atomic_store_n(&life.stop,1,__ATOMIC_RELEASE);ft_note(FT_LIFE_UNLOCK,ESTALE,rc,0,0);return ESTALE;}return rc;}
static void proc(SceUID p){if(p>0&&(uint32_t)p==__atomic_load_n(&expected_pid,__ATOMIC_ACQUIRE)){__atomic_store_n(&early_exit,1,__ATOMIC_RELEASE);ml_event(&life,(uint32_t)p);}}
static int create(SceUID p,SceProcEventInvokeParam2 *a,int x){(void)a;(void)x;proc(p);return 0;}
static int exit_event(SceUID p,SceProcEventInvokeParam1 *a,int x){(void)a;(void)x;proc(p);return 0;}
static const SceProcEventHandler handlers={.size=sizeof handlers,.create=create,.exit=exit_event,.kill=exit_event};
static int cp_in(void *d,const void *p,size_t n){return vl_stopped()||ksceKernelMemcpyUserToKernel(d,p,n)!=0||vl_stopped();}
static int cp_out(void *d,const void *p,size_t n){return vl_stopped()||ksceKernelMemcpyKernelToUser(d,p,n)!=0||vl_stopped();}
static const CHCopy copies={cp_in,cp_out};
/* A one-shot arm, never re-register/reuse the callback on this module.
 * Caller must pin/verify the intended process across arm; an ID alone
 * cannot prove historical process identity before registration. */
int vl_arm(GManager *g,const struct vr_plan *r,uint32_t p,const uint8_t n[16]){
 if(__atomic_exchange_n(&attempted,1,__ATOMIC_ACQ_REL))return ESTALE;
 CHIdentity before=observe((SceUID)p,0);if(!before.title_ok)return EACCES;
 __atomic_store_n(&expected_pid,p,__ATOMIC_RELEASE);
 mutex=ksceKernelCreateMutex("vt41life",0,0,NULL);if(mutex<0)return EIO;
 events=ksceKernelRegisterProcEventHandler("vt41life",&handlers,0);if(events<0)return EIO;
 if(!take_lock())return EBUSY;
 CHIdentity after=observed();int rc=ESTALE;
 if(after.title_ok&&after.pid==before.pid&&after.thread==before.thread&&!__atomic_load_n(&early_exit,__ATOMIC_ACQUIRE))rc=ml_arm(&life,g,r,after,n,now_ms());
 if(!rc&&!__atomic_load_n(&early_exit,__ATOMIC_ACQUIRE)&&!ml_stopped(&life))__atomic_store_n(&enabled,1,__ATOMIC_RELEASE);else{ml_kill(&life);rc=ESTALE;}
 return finish(rc);
}
static int checked(void){if(vl_stopped()){ft_note(FT_LIFE_CHECK,ESTALE,life.state,1,0);ml_kill(&life);return ESTALE;}int rc=ml_poll(&life,observed(),now_ms());ft_note(FT_LIFE_CHECK,rc,life.state,0,0);return rc;}
static int syscall_entry(unsigned op,void *u,uint32_t n){
 int rc=EACCES;CHIdentity i=observe(ksceKernelGetProcessId(),1);
 if(!i.title_ok||i.pid!=__atomic_load_n(&expected_pid,__ATOMIC_ACQUIRE))return rc;
 if(!available())return ESTALE;
 if(!take_lock())return EBUSY;
 i=observe(ksceKernelGetProcessId(),1);
 if(!i.title_ok||i.pid!=__atomic_load_n(&expected_pid,__ATOMIC_ACQUIRE))rc=EACCES;
 else if((rc=checked())==0){if(op==0)rc=ml_bind(&life,i,u,n,&copies,now_ms());else if(op==1)rc=ml_exchange(&life,i,u,n,&copies,now_ms());else rc=ml_owner_close(&life,i,now_ms());if(op!=2&&vl_stopped()){ml_kill(&life);rc=ESTALE;}}
 if(rc!=EBUSY&&rc!=EAGAIN)ft_note(FT_LIFE_USER,rc,op,life.state,0);
 return finish(rc);
}
int vt41Bind(void *u,uint32_t n){int saved;ENTER_SYSCALL(saved);int rc=syscall_entry(0,u,n);EXIT_SYSCALL(saved);return rc;}
int vt41Exchange(void *u,uint32_t n){int saved;ENTER_SYSCALL(saved);int rc=syscall_entry(1,u,n);EXIT_SYSCALL(saved);return rc;}
int vt41Close(void){int saved;ENTER_SYSCALL(saved);int rc=syscall_entry(2,NULL,0);EXIT_SYSCALL(saved);return rc;}
int vl_poll(void){if(!take_lock())return EBUSY;return finish(checked());}
int vl_step(void){if(!take_lock())return EBUSY;int rc=checked();if(!rc)rc=ml_step(&life,observed(),now_ms());if(rc!=EBUSY&&rc!=EAGAIN)ft_note(FT_LIFE_STEP,rc,life.state,0,0);return finish(rc);}
int vl_offer(const uint8_t *p,size_t n){if(!take_lock())return EBUSY;int rc=checked();if(!rc)rc=ml_offer(&life,observed(),p,n,now_ms());if(rc!=EBUSY&&rc!=EAGAIN&&rc!=ENOSPC)ft_note(FT_LIFE_OFFER,rc,life.state,0,0);return finish(rc);}
int vl_native(uint32_t ip,GEvent *e){if(!e)return EINVAL;explicit_bzero(e,sizeof *e);if(!take_lock())return EBUSY;int rc=checked();if(!rc)rc=ml_native(&life,observed(),ip,e,now_ms());rc=finish(rc);if(rc||vl_stopped()){explicit_bzero(e,sizeof *e);if(!rc)rc=ESTALE;}if(rc!=EBUSY&&rc!=EAGAIN)ft_note(FT_LIFE_NATIVE,rc,0,ip,0);return rc;}
int vl_stop(void){
 /* Same serialized worker as arm. Latch no future arm, even on early abort. */
 __atomic_store_n(&attempted,1,__ATOMIC_RELEASE);__atomic_store_n(&enabled,0,__ATOMIC_RELEASE);__atomic_store_n(&life.stop,1,__ATOMIC_RELEASE);
 if(__atomic_load_n(&poison,__ATOMIC_ACQUIRE))return ESTALE;
 if(mutex<0){if(life.state!=ML_FRESH&&life.state!=ML_DEAD)return ESTALE;ml_kill(&life);return 0;}
 if(!take_lock())return EBUSY;
 if(__atomic_load_n(&poison,__ATOMIC_ACQUIRE))return finish(ESTALE);
 ml_kill(&life);return finish(0);
}
/* The linked probe is inert: it does not arm, load modules or touch routes.
 * Refuse unload, including on partial registration; future integrated
 * launcher must explicitly prove quiescence before allowing removal. */
int module_start(SceSize argc,const void *args){(void)argc;(void)args;return SCE_KERNEL_START_SUCCESS;}
int module_stop(SceSize argc,const void *args){(void)argc;(void)args;return SCE_KERNEL_STOP_CANCEL;}

#include "drain.h"
int vl_bound(void){if(!take_lock())return EBUSY;int rc=checked();if(!rc&&life.state!=ML_BOUND)rc=EAGAIN;return finish(rc);}
/* Worker-only locked snapshot. A BUSY result exposes no snapshot. */
int vl_snapshot(V41Snapshot *s){if(!s)return EINVAL;explicit_bzero(s,sizeof *s);if(!take_lock())return EBUSY;int rc=checked();if(!rc&&(life.state!=ML_BOUND||life.channel.count!=1||life.g->count!=1))rc=ESTALE;
 if(!rc){s->empty=1;for(unsigned i=0;i<1;i++){CHPeer *p=&life.channel.peer[i];GPeer *g=&life.g->peer[i];if(p->ip!=g->ip||memcmp(p->key,g->key,32)){rc=ESTALE;break;}s->rx[i]=p->rx.read_seq;s->tx[i]=p->tx.write_seq;if(p->rx.count||p->tx.count||p->rx.read_seq!=p->rx.write_seq||p->tx.read_seq!=p->tx.write_seq||p->native.event.kind||g->count)s->empty=0;}}
 rc=finish(rc);if(rc||vl_stopped()){explicit_bzero(s,sizeof *s);if(!rc)rc=ESTALE;}return rc;
}
