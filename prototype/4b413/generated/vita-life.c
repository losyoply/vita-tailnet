#include "owner_title.h"
#include "fault.h"
#include "vita-life.h"
#include "epoch_gate.h"
#include "resident_recycle.h"
#include <psp2kern/kernel/cpu.h>
#include <psp2kern/kernel/sysmem.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/threadmgr/misc.h>
#include <psp2kern/kernel/processmgr.h>
#include <psp2kern/kernel/proc_event.h>
#include <psp2kern/kernel/modulemgr.h>
extern int ksceKernelSysrootGetProcessTitleId(SceUID,char *,SceSize);
static MultiLife life;static RetireGate admission;static int retired,retire_rc;
static SceUID mutex=-1,events=-1;
static uint32_t enabled,poison,attempted,expected_pid,early_exit;
static uint64_t now_ms(void){return (uint64_t)ksceKernelGetSystemTimeWide()/1000u;}
static CHIdentity observe(SceUID p,int caller){CHIdentity i={0};char title[32]={0};if(p<=0||ksceKernelSysrootGetProcessTitleId(p,title,sizeof title)<0||!vt_owner_title(title))return i;SceUID t=ksceKernelGetProcessMainThread(p);if(t<=0||(caller&&ksceKernelGetThreadId()!=t))return i;i.pid=(uint32_t)p;i.thread=(uint32_t)t;i.title_ok=1;return i;}
static CHIdentity observed(void){return observe((SceUID)__atomic_load_n(&expected_pid,__ATOMIC_ACQUIRE),0);}
static int available(void){return __atomic_load_n(&enabled,__ATOMIC_ACQUIRE)&&!__atomic_load_n(&poison,__ATOMIC_ACQUIRE);}
int vl_stopped(void){return !available()||ml_stopped(&life)||__atomic_load_n(&early_exit,__ATOMIC_ACQUIRE);}
static int take_lock_at(uint32_t e){if(!rg_enter_at(&admission,e))return 0;if(mutex>=0&&ksceKernelTryLockMutex(mutex,1)==0)return 1;(void)rg_leave_at(&admission,e);return 0;}
static int take_lock(void){return take_lock_at(rg_epoch(&admission));}
static int finish(int rc){if(ksceKernelUnlockMutex(mutex,1)!=0){__atomic_store_n(&poison,1,__ATOMIC_RELEASE);__atomic_store_n(&enabled,0,__ATOMIC_RELEASE);__atomic_store_n(&life.stop,1,__ATOMIC_RELEASE);ft_note(FT_LIFE_UNLOCK,ESTALE,rc,0,0);rg_leave(&admission);return ESTALE;}rg_leave(&admission);return rc;}
static void proc(SceUID p){uint32_t e=rg_epoch(&admission);if(!rg_enter_at(&admission,e))return;
 if(p>0&&(uint32_t)p==__atomic_load_n(&expected_pid,__ATOMIC_ACQUIRE)){__atomic_store_n(&early_exit,1,__ATOMIC_RELEASE);ml_event(&life,(uint32_t)p);}
 (void)rg_leave_at(&admission,e);
}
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
extern int vt_sleep_live(void),vt_sleep_inspect(void);
static int syscall_entry(unsigned op,void *u,uint32_t n){
 if(!vt_sleep_inspect()||(op!=2&&!vt_sleep_live()))return EAGAIN;
 uint32_t epoch=rg_epoch(&admission);int rc=EACCES;CHIdentity i=observe(ksceKernelGetProcessId(),1);
 if(!i.title_ok||i.pid!=__atomic_load_n(&expected_pid,__ATOMIC_ACQUIRE))return rc;
 if(!available())return ESTALE;
 if(!take_lock_at(epoch))return EBUSY;
 i=observe(ksceKernelGetProcessId(),1);
 if(!i.title_ok||i.pid!=__atomic_load_n(&expected_pid,__ATOMIC_ACQUIRE))rc=EACCES;
 else if((rc=checked())==0){if(op==0)rc=ml_bind(&life,i,u,n,&copies,now_ms());else if(op==1)rc=ml_exchange(&life,i,u,n,&copies,now_ms());else rc=ml_owner_close(&life,i,now_ms());if(op!=2&&vl_stopped()){ml_kill(&life);rc=ESTALE;}}
 if(rc!=EBUSY&&rc!=EAGAIN)ft_note(FT_LIFE_USER,rc,op,life.state,0);
 return finish(rc);
}
int vt41Bind(void *u,uint32_t n){int saved;ENTER_SYSCALL(saved);int rc=syscall_entry(0,u,n);EXIT_SYSCALL(saved);return rc;}
int vt41Exchange(void *u,uint32_t n){int saved;ENTER_SYSCALL(saved);int rc=syscall_entry(1,u,n);EXIT_SYSCALL(saved);return rc;}
int vt41Close(void){int saved;ENTER_SYSCALL(saved);int rc=syscall_entry(2,NULL,0);EXIT_SYSCALL(saved);return rc;}
int vl_cancel_pending(void){if(!take_lock())return EBUSY;int rc=checked();
 if(!rc&&life.state!=ML_BOUND)rc=ESTALE;
 if(!rc)rc=gm_cancel_pending(life.g,life.r,now_ms());
 if(!rc&&vl_stopped())rc=ESTALE;
 return finish(rc);
}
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
/* Terminal, worker-only. First close IPC, then exclude all future
 * lock users, including a syscall preempted before take_lock(). */
/* Internal only. Never reopen an admission gate before the old
 * callback and mutex have been retired, or on uncertain release. */
int vl_recycle(const VSession *s,const WorkerJoin *j){
 if(!retired||retire_rc||events>=0||mutex>=0||__atomic_load_n(&enabled,__ATOMIC_ACQUIRE)||
    __atomic_load_n(&poison,__ATOMIC_ACQUIRE)||__atomic_load_n(&expected_pid,__ATOMIC_ACQUIRE))return ESTALE;
 uint32_t e=rg_epoch(&admission);
 int rc=recycle_life(&life,&admission,s,j);if(rc)return rc;
 retired=retire_rc=0;__atomic_store_n(&attempted,0,__ATOMIC_RELEASE);__atomic_store_n(&early_exit,0,__ATOMIC_RELEASE);
 return rg_reopen(&admission,e)?0:ESTALE;
}
int vl_retire(void){
 if(retired)return retire_rc;
 int rc=EBUSY;
 for(unsigned i=0;i<2000&&rc==EBUSY;i++){rc=vl_stop();if(rc==EBUSY)ksceKernelDelayThread(1000);}
 rg_seal(&admission);__atomic_store_n(&expected_pid,0,__ATOMIC_RELEASE);
 for(unsigned i=0;i<2000&&!rg_drained(&admission);i++)ksceKernelDelayThread(1000);
 if(!rg_drained(&admission))return EBUSY;
 retired=1;retire_rc=rc;
 if(events>=0){int x=ksceKernelUnregisterProcEventHandler(events);if(x<0)retire_rc=EIO;else events=-1;}
 /* Do not destroy a possibly locked or poisoned mutex. */
 if(mutex>=0&&!retire_rc&&!__atomic_load_n(&poison,__ATOMIC_ACQUIRE)){int x=ksceKernelDeleteMutex(mutex);if(x<0)retire_rc=EIO;else mutex=-1;}
 return retire_rc;
}
/* The linked probe is inert: it does not arm, load modules or touch routes.
 * Refuse unload, including on partial registration; future integrated
 * launcher must explicitly prove quiescence before allowing removal. */
int vt_old_module_start(SceSize argc,const void *args){(void)argc;(void)args;return SCE_KERNEL_START_SUCCESS;}
int vt_old_module_stop(SceSize argc,const void *args){(void)argc;(void)args;return SCE_KERNEL_STOP_CANCEL;}

#include "drain42.h"
int vl_bound(void){if(!take_lock())return EBUSY;int rc=checked();if(!rc&&life.state!=ML_BOUND)rc=EAGAIN;return finish(rc);}
/* Worker-only locked snapshot. A BUSY result exposes no snapshot. */
static unsigned drain_channel_mask;
unsigned vl_drain_mask(void){return drain_channel_mask;}
int vl_snapshot(V42Snapshot *s){drain_channel_mask=0;if(!s)return EINVAL;explicit_bzero(s,sizeof *s);if(!take_lock()){drain_channel_mask=0x400;return EBUSY;}int rc=checked();if(!rc&&(life.state!=ML_BOUND||!life.channel.count||life.channel.count>MP_PEERS||life.g->count!=life.channel.count))rc=ESTALE;
 if(!rc){s->empty=1;s->count=life.channel.count;s->cancelled_manager=life.g->cancelled;for(unsigned i=0;i<s->count;i++){CHPeer *p=&life.channel.peer[i];GPeer *g=&life.g->peer[i];if(p->ip!=g->ip||memcmp(p->key,g->key,32)){rc=ESTALE;break;}s->rx[i]=p->rx.read_seq;s->tx[i]=p->tx.write_seq;if(p->rx.count||p->rx.read_seq!=p->rx.write_seq)drain_channel_mask|=0x10;if(p->tx.count||p->tx.read_seq!=p->tx.write_seq)drain_channel_mask|=0x20;if(p->native.event.kind)drain_channel_mask|=0x40;if(g->count)drain_channel_mask|=0x80;if(p->rx.count||p->tx.count||p->rx.read_seq!=p->rx.write_seq||p->tx.read_seq!=p->tx.write_seq||p->native.event.kind||g->count)s->empty=0;}}
 rc=finish(rc);if(rc||vl_stopped()){explicit_bzero(s,sizeof *s);if(!rc)rc=ESTALE;}return rc;
}

int vl_resume_sync(uint32_t wake,ChannelResume *out){
 if(!out||!vt_sleep_inspect()||vt_sleep_live())return ESTALE;
 if(!take_lock())return EBUSY;
 int rc=checked();if(!rc&&life.state!=ML_BOUND)rc=ESTALE;
 if(!rc)rc=ch_resume_sync(&life.channel,life.g,life.r,observed(),now_ms(),wake,out);
 rc=finish(rc);if(rc||vl_stopped()){explicit_bzero(out,sizeof *out);return rc?rc:ESTALE;}return 0;
}
