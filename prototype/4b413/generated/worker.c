#include "worker.h"
#include "resident_recycle.h"
#include "scope_refresh.h"
#include "proof_time.h"
extern uint64_t dw_route_sample_at(void);
#include "vita-life.h"
#include "../4b30b/native.h"
#include "../4b31b/fresh.h"
#include <psp2kern/kernel/threadmgr.h>
#include <errno.h>
extern int vt_local_node_key(void *,uint8_t[32]);
extern int vpin_check(uint32_t);
extern int vn_start_network(uint64_t,uint32_t,const uint32_t *,unsigned,VNScope,void *);
extern void vn_quarantine(void);
extern void vn_resident_check_active(unsigned);
extern unsigned vn_resident_uncertain(void);
static NO core;static NO_Plan plan;static GManager gm;static struct vr_plan route;
static DWProof proof;static void *proof_ctx;static uint32_t pid;static uint8_t nonce[16];static unsigned state,attached,prepared_native,arm_attempted,clear_ok,fresh_valid;static uint64_t at;
static SceUID thread=-1;static unsigned next_index,next_flags;static unsigned scope_refreshes,scope_fault;static uint32_t scope_age_max,scope_reason,scope_wait,scope_read_age;
static uint64_t now(void){return (uint64_t)ksceKernelGetSystemTimeWide()/1000u;}
static int self(void){return thread>0&&ksceKernelGetThreadId()==thread;}
extern int vt_sleep_live(void);
static int scope(void *ctx,uint64_t owner){(void)ctx;fresh_valid=0;unsigned idx=0;uint64_t begin=now();
 if(!self()||owner!=plan.owner||vpin_check(pid)||!proof){scope_fault=1;return 0;}
 if(!proof(proof_ctx,owner,&idx)){if(vt_sleep_live())scope_fault=2;return 0;}
 int pin=vpin_check(pid);uint64_t end=now(),sample=dw_route_sample_at();
 scope_wait=sample>=begin&&sample-begin<=UINT32_MAX?(uint32_t)(sample-begin):UINT32_MAX;
 scope_read_age=end>=sample&&end-sample<=UINT32_MAX?(uint32_t)(end-sample):UINT32_MAX;
 scope_reason=pt_check(idx,route.count?route.pending[0].ifindex:0,begin,sample,end,!pin);
 if(scope_reason){scope_fault=3;return 0;}
 at=sample;fresh_valid=1;return (int)idx;}
unsigned dw_scope_fault(void){return scope_fault;}
unsigned dw_scope_reason(void){return scope_reason;}
unsigned dw_scope_wait(void){return scope_wait;}
unsigned dw_scope_read_age(void){return scope_read_age;}
unsigned dw_scope_refreshes(void){return scope_refreshes;}
unsigned dw_scope_age_max(void){return scope_age_max;}
/* Never close crypto concurrently with the channel's serialized operations.
 * On failed proof the native stop path first closes the channel. */
extern int vt_sleep_live(void);
static int guard(void *ctx,uint64_t owner){(void)ctx;if(!vt_sleep_live())return 0;
 int identity=self()&&state==4&&core.state==NO_ENABLED&&owner==plan.owner&&!vpin_check(pid);uint64_t n=now();
 if(n>=at&&n-at<=UINT32_MAX&&n-at>scope_age_max)scope_age_max=(uint32_t)(n-at);
 int action=sr_decide(fresh_valid,identity,at,n);if(action==SR_DENY){if(!scope_fault)scope_fault=4;return 0;}
 if(action==SR_REFRESH){scope_refreshes++;if(!scope(NULL,owner))return 0;}
 int pin=vpin_check(pid);n=now();if(fr_reason(fresh_valid,pin,at,n,&(uint32_t){0})){scope_fault=5;return 0;}
 return self()&&state==4&&core.state==NO_ENABLED&&owner==plan.owner;
}
unsigned vw_final_reason(uint32_t *age,int *pin_rc){*pin_rc=vpin_check(pid);return fr_reason(fresh_valid,*pin_rc,at,now(),age);}
int vw_rx_prepare(void){return guard(NULL,plan.owner)?0:ESTALE;}
void dynamic_core_clear(void){clear_ok=no_stop(&core)==0;}
/* Exclusive lifecycle controller only, after independent retirement.
 * Reset software objects without touching the resident native descriptor. */
int dw_recycle(const VSession *s,const WorkerJoin *j,unsigned index,unsigned flags){
 if(!index||(flags!=0x8802u&&flags!=0x8c02u)||state!=5||!clear_ok||!prepared_native||fresh_valid)return ESTALE;
 if(recycle_core(&core,&gm,s,j))return ESTALE;
 explicit_bzero(&plan,sizeof plan);explicit_bzero(&route,sizeof route);explicit_bzero(nonce,sizeof nonce);
 proof=NULL;proof_ctx=NULL;pid=0;state=attached=prepared_native=arm_attempted=clear_ok=fresh_valid=0;
 at=0;thread=-1;scope_refreshes=scope_fault=scope_age_max=scope_reason=scope_wait=scope_read_age=0;next_index=index;next_flags=flags;
 return 0;
}
extern int vn_prepare_resident(int,unsigned,unsigned);
int dw_prepare(const NO_Plan *p,uint32_t process,const uint8_t n[16],int fd,DWProof check,void *ctx){
 if(state||!p||!n||!process||fd<0||!check||vpin_check(process))return EACCES;
 unsigned any=0;for(unsigned i=0;i<16;i++)any|=n[i];if(!any)return EINVAL;
 state=1;thread=ksceKernelGetThreadId();if(thread<=0)return EIO;pid=process;plan=*p;memcpy(nonce,n,16);proof=check;proof_ctx=ctx;
 int rc=no_prepare(&core,&plan,vt_local_node_key,NULL);if(rc){state=5;return rc;}
 attached=1;rc=next_index?vn_prepare_resident(fd,next_index,next_flags):vn_prepare(fd);if(rc){(void)dw_stop();return rc;}prepared_native=1;return 0;
}
int dw_config(void){if(!self()||state!=1||!attached||vpin_check(pid))return EACCES;int rc=vn_config();if(!rc)state=2;else (void)dw_stop();return rc;}
int dw_link(void){if(!self()||state!=2||vpin_check(pid))return EACCES;int rc=vn_link();if(!rc)state=3;else (void)dw_stop();return rc;}
int dw_arm(void){
 if(!self()||state!=3||vpin_check(pid))return EACCES;
 int idx=scope(NULL,plan.owner);if(!idx){(void)dw_stop();return ESTALE;}
 vn_resident_check_active((unsigned)idx);if(vn_resident_uncertain()){(void)dw_stop();return EIO;}
 memset(&route,0,sizeof route);route.count=plan.snapshot.count;route.owner=plan.owner;route.ready=1;
 for(unsigned i=0;i<route.count;i++)route.pending[i]=(struct vr_entry){plan.snapshot.peers[i].ip,plan.snapshot.ip,(unsigned)idx,plan.owner};
 extern int vn_resume_flush(uint64_t,VNScope,void *);
 int rc=vn_resume_flush(plan.owner,scope,NULL);if(!rc)rc=no_enable(&core,plan.owner,plan.snapshot.generation);if(!rc)rc=gm_start(&gm,&route);if(!rc){arm_attempted=1;rc=vl_arm(&gm,&route,pid,nonce);}
 if(rc){(void)dw_stop();return rc;}state=4;
 if(!scope(NULL,plan.owner)){(void)dw_stop();return ESTALE;}
 uint32_t ips[MP_PEERS];for(unsigned i=0;i<route.count;i++)ips[i]=route.pending[i].dst;
 rc=vn_start_network(plan.owner,plan.snapshot.ip,ips,route.count,guard,NULL);if(rc)(void)dw_stop();return rc;
}
int dw_step(void){if(!vt_sleep_live())return EAGAIN;if(!self()||state!=4)return EACCES;if(!guard(NULL,plan.owner)){if(!vt_sleep_live())return EAGAIN;(void)dw_stop();return ESTALE;}int rc=vn_step();if(!vt_sleep_live())return EAGAIN;if(rc&&rc!=EAGAIN&&rc!=EBUSY)(void)dw_stop();return rc;}
int dw_stop(void){
 if(!self()||!state)return EACCES;
 fresh_valid=0;state=5;if(prepared_native){int rc=vn_stop();if(rc)return rc;return clear_ok&&vn_quiesced()?0:EIO;}
 /* Partial attach is still uncertain: never authorize removal or unload.
  * Fully prepared but not yet armed drivers use the actual vn_stop proof. */
 if(attached){vn_quarantine();}
 if(arm_attempted){int rc=vl_stop();if(rc)return rc;}
 gm_stop(&gm);clear_ok=no_stop(&core)==0;return attached||!clear_ok?EIO:0;
}
int dw_quiet(void){return self()&&state==5&&clear_ok&&(prepared_native?vn_quiesced():!attached);}

int dw_resume_scope(unsigned index,uint64_t sampled){
 uint64_t n=now();if(!self()||state!=4||core.state!=NO_ENABLED||vpin_check(pid)||!route.count||index!=route.pending[0].ifindex||!sampled||sampled>n||n-sampled>10000u||scope_fault)return 0;
 at=sampled;fresh_valid=1;return 1;
}
