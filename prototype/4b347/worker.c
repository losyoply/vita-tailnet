#include "worker.h"
#include "../4b308/vita-life.h"
#include "../4b30b/native.h"
#include "../4b31b/fresh.h"
#include <psp2kern/kernel/threadmgr.h>
#include <errno.h>
extern int vt_local_node_key(void *,uint8_t[32]);
extern int vpin_check(uint32_t);
extern int vn_start_dynamic(uint64_t,uint32_t,uint32_t,VNScope,void *);
extern void vn_quarantine(void);
static NO core;static NO_Plan plan;static GManager gm;static struct vr_plan route;
static DWProof proof;static void *proof_ctx;static uint32_t pid;static uint8_t nonce[16];static unsigned state,attached,prepared_native,arm_attempted,clear_ok,fresh_valid;static uint64_t at;
static SceUID thread=-1;
static uint64_t now(void){return (uint64_t)ksceKernelGetSystemTimeWide()/1000u;}
static int self(void){return thread>0&&ksceKernelGetThreadId()==thread;}
static int scope(void *ctx,uint64_t owner){(void)ctx;fresh_valid=0;unsigned idx=0;uint64_t begin=now();if(!self()||owner!=plan.owner||vpin_check(pid)||!proof||!proof(proof_ctx,owner,&idx)||!idx||(route.count&&route.pending[0].ifindex!=idx)||vpin_check(pid)||now()<begin||now()-begin>FR_MAX)return 0;at=begin;fresh_valid=1;return (int)idx;}
/* Never close crypto concurrently with the channel's serialized operations.
 * On failed proof the native stop path first closes the channel. */
static int guard(void *ctx,uint64_t owner){(void)ctx;uint64_t n=now();return self()&&state==4&&core.state==NO_ENABLED&&owner==plan.owner&&!vpin_check(pid)&&fresh_valid&&n>=at&&n-at<=FR_MAX;}
unsigned vw_final_reason(uint32_t *age,int *pin_rc){*pin_rc=vpin_check(pid);return fr_reason(fresh_valid,*pin_rc,at,now(),age);}
int vw_rx_prepare(void){return guard(NULL,plan.owner)?0:ESTALE;}
void dynamic_core_clear(void){clear_ok=no_stop(&core)==0;}
int dw_prepare(const NO_Plan *p,uint32_t process,const uint8_t n[16],int fd,DWProof check,void *ctx){
 if(state||!p||!n||!process||fd<0||!check||vpin_check(process))return EACCES;
 unsigned any=0;for(unsigned i=0;i<16;i++)any|=n[i];if(!any)return EINVAL;
 state=1;thread=ksceKernelGetThreadId();if(thread<=0)return EIO;pid=process;plan=*p;memcpy(nonce,n,16);proof=check;proof_ctx=ctx;
 int rc=no_prepare(&core,&plan,vt_local_node_key,NULL);if(rc){state=5;return rc;}
 attached=1;rc=vn_prepare(fd);if(rc){(void)dw_stop();return rc;}prepared_native=1;return 0;
}
int dw_config(void){if(!self()||state!=1||!attached||vpin_check(pid))return EACCES;int rc=vn_config();if(!rc)state=2;else (void)dw_stop();return rc;}
int dw_link(void){if(!self()||state!=2||vpin_check(pid))return EACCES;int rc=vn_link();if(!rc)state=3;else (void)dw_stop();return rc;}
int dw_arm(void){
 if(!self()||state!=3||vpin_check(pid))return EACCES;
 int idx=scope(NULL,plan.owner);if(!idx){(void)dw_stop();return ESTALE;}
 route=(struct vr_plan){.pending={{plan.snapshot.peers[0].ip,plan.snapshot.ip,(unsigned)idx,plan.owner}},.count=1,.owner=plan.owner,.ready=1};
 int rc=no_enable(&core,plan.owner,plan.snapshot.generation);if(!rc)rc=gm_start(&gm,&route);if(!rc){arm_attempted=1;rc=vl_arm(&gm,&route,pid,nonce);}
 if(rc){(void)dw_stop();return rc;}state=4;
 if(!scope(NULL,plan.owner)){(void)dw_stop();return ESTALE;}
 rc=vn_start_dynamic(plan.owner,plan.snapshot.ip,plan.snapshot.peers[0].ip,guard,NULL);if(rc)(void)dw_stop();return rc;
}
int dw_step(void){if(!self()||state!=4)return EACCES;if(!scope(NULL,plan.owner)||!guard(NULL,plan.owner)){(void)dw_stop();return ESTALE;}int rc=vn_step();if(rc&&rc!=EAGAIN&&rc!=EBUSY)(void)dw_stop();return rc;}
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
