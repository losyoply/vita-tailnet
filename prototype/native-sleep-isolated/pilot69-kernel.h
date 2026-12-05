/* Only included in the independently loaded diagnostic kernel. One
 * main-thread owner, one bounded slot per direction, one worker. */
#include "pilot69-wire.h"
#include "forward-session.h"
#include <psp2kern/kernel/sysmem.h>
#include <errno.h>
static unsigned p69_lock,p69_open,p69_state,p69_out,p69_in,p69_sent,p69_received;
static SceUID p69_pid;
static P69Message p69_plan;
static uint8_t p69_tx[P69_LEN],p69_rx[P69_LEN];
static FreshForward p69_forward;
static int p69_enter(void){unsigned zero=0;return __atomic_compare_exchange_n(&p69_lock,&zero,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED);}
static void p69_leave(void){__atomic_store_n(&p69_lock,0,__ATOMIC_RELEASE);}
int vtPilot69(void *u,unsigned n){
 int s,rc=EACCES;ENTER_SYSCALL(s);SceUID pid=ksceKernelGetProcessId();char title[32]={0};
 if(!u||n!=sizeof(P69Message)||pid<=0||ksceKernelGetThreadId()!=ksceKernelGetProcessMainThread(pid)||ksceKernelSysrootGetProcessTitleId(pid,title,sizeof title)<0||memcmp(title,"VTBG00004",10))goto done;
 if(!p69_enter()){rc=EAGAIN;goto done;}
 P69Message m={0};if(ksceKernelMemcpyUserToKernel(&m,u,sizeof m)){rc=EFAULT;goto unlock;}
 if((!p69_open&&m.op!=P69_STATUS)||m.epoch!=np_kernel_event()||!np_kernel_io()){rc=ESTALE;goto unlock;}
 if(m.op==P69_START){if(p69_state||!p69_start_valid(&m)){rc=EINVAL;goto unlock;}p69_pid=pid;p69_plan=m;p69_state=1;rc=0;goto unlock;}
 if(pid!=p69_pid||!p69_same(&m,&p69_plan)){rc=EACCES;goto unlock;}
 if(m.op==P69_STATUS){m.len=p69_state;rc=ksceKernelMemcpyKernelToUser(u,&m,sizeof m)?EFAULT:0;goto unlock;}
 if(m.op==P69_STOP){if(p69_state==1||p69_state==2)p69_state=3;rc=0;goto unlock;}
 if(p69_state!=2){rc=EAGAIN;goto unlock;}
 if(m.op==P69_TAKE){if(!p69_out){rc=EAGAIN;goto unlock;}m.len=P69_LEN;memcpy(m.ip,p69_tx,P69_LEN);if(ksceKernelMemcpyKernelToUser(u,&m,sizeof m)){rc=EFAULT;goto unlock;}memset(p69_tx,0,sizeof p69_tx);p69_out=0;p69_sent=1;rc=0;}
 else if(m.op==P69_PUT){if(p69_in||p69_received||!p69_sent||!p69_ip(m.ip,m.len,&p69_plan,1)){rc=EINVAL;goto unlock;}memcpy(p69_rx,m.ip,P69_LEN);p69_in=1;rc=0;}
 else rc=EINVAL;
unlock:p69_leave();
done:EXIT_SYSCALL(s);return rc;
}
typedef struct {QueryContext *q;uint32_t rx,ev,deq;} P69Native;
static int p69_ready(void *v,FFToken t){P69Native *p=v;return p69_state==2&&p69_plan.epoch==t.native&&owned(p->q->cont,p->q->a,p->q->f,p->q->mac);}
static int p69_retired(void *v,FFToken t){(void)v;(void)t;return !p69_out&&!p69_in;}
static int p69_pull(void *v,FFToken t,uint8_t *p,size_t cap,size_t *n){P69Native *x=v;unsigned z=0;*n=0;if(cap<FRAME_MAX||!p69_ready(v,t))return ESTALE;int rc=dequeue_local(x->q,x->deq,p,&z);if(rc>0){*n=z;return 0;}return rc<0?EIO:EAGAIN;}
static int p69_inject(void *v,FFToken t,const uint8_t *p,size_t n){P69Native *x=v;if(!p69_ready(v,t)||n!=64)return EIO;return inject_local(x->q,x->rx,x->ev,p,(unsigned)n)?0:EIO;}
static int p69_offer(void *v,FFToken t,const uint8_t *p,size_t n){if(!p69_ready(v,t)||!p69_ip(p,n,&p69_plan,0))return EACCES;if(p69_out||p69_sent)return EACCES;memcpy(p69_tx,p,n);p69_out=1;return 0;}
static int p69_take(void *v,FFToken t,unsigned i,uint8_t *p,size_t cap,size_t *n){*n=0;if(i||cap<P69_LEN||!p69_ready(v,t))return EIO;if(!p69_in)return EAGAIN;memcpy(p,p69_rx,P69_LEN);*n=P69_LEN;memset(p69_rx,0,sizeof p69_rx);p69_in=0;p69_received=1;return 0;}
static int pilot69_worker(QueryContext *q,uint32_t rx,uint32_t ev,uint32_t deq){
 if(!p69_enter())return 0;
 p69_open=1;p69_leave();
 int ok=0;P69Native p={q,rx,ev,deq};FFToken token={0,0,1};FFBackend b={&p,p69_ready,p69_retired,p69_pull,p69_inject,p69_offer,p69_take};
 for(unsigned i=0;i<1800&&np_kernel_io();i++){
  if(marker_present(STOP_GATE,STOP_VALUE))break;
  if(p69_enter()){
   if(p69_state==1){uint32_t peers[ME_N]={p69_plan.peer};const uint8_t pm[ME_N][6]={{2,0x56,0x54,0x30,2,1}};p69_state=2;if(ff_start(&p69_forward,&b,token,p69_plan.own,q->mac,peers,pm,1,i*100u)){p69_state=4;}}
   if(p69_state==2&&ff_step(&p69_forward,token,i*100u))p69_state=4;
   if(p69_state==3||p69_state==4){ok=p69_state==3&&p69_sent&&p69_received&&p69_forward.edge.peer[0].injected==1;ff_park(&p69_forward,token);memset(p69_tx,0,sizeof p69_tx);memset(p69_rx,0,sizeof p69_rx);p69_out=p69_in=0;(void)ff_retire(&p69_forward,token);p69_state=ok?5:4;p69_leave();break;}
   p69_leave();
  }
  ksceKernelDelayThread(100000);
 }
 if(p69_enter()){p69_open=0;if(p69_state!=5)p69_state=4;me_stop(&p69_forward.edge);memset(p69_tx,0,sizeof p69_tx);memset(p69_rx,0,sizeof p69_rx);p69_out=p69_in=0;p69_leave();}
 record(q->fd,"pilot_worker_pass",ok);return ok;
}
