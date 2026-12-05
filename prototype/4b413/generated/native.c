#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/threadmgr/misc.h>
#include <psp2kern/kernel/sysmem.h>
#include <psp2kern/io/fcntl.h>
#include <taihen.h>
#include <string.h>
#include "attach-contract.h"
#include "alloc-contract.h"
#include "mem-query.h"
#include "packet-meta.h"
#include "payload-check.h"
#include "local-wire.h"

#include "edge-burst.h"
#include "../4b300/capacity.h"
#include "native.h"
#include <errno.h>
#include "trace.h"
#include "fresh.h"
#include "resident_epoch.h"
#include "resident_boundary.h"
#include "../4b368/final_tx.h"
extern int module_get_export_func(SceUID,const char *,uint32_t,uint32_t,uintptr_t *);
static uint32_t desc[D_WORDS] __attribute__((aligned(16)));
static volatile unsigned events[4];
static ResidentEpoch driver_epoch;
static unsigned io_enabled,admin_enabled;
static SceUID compact_fd=-1;
static Trace trace;static unsigned native_uncertain;
extern int vt_memory_record(int,const char *,uint32_t);
static int disk_record(SceUID fd,const char *k,uint32_t v){return vt_memory_record(fd,k,v);}
static int record(SceUID fd,const char *k,uint32_t v){
 if((!strcmp(k,"control_quarantined")||!strcmp(k,"pair_quarantined")||!strcmp(k,"io_quarantined")||!strcmp(k,"final_guard_quarantine")||!strcmp(k,"duplicate_handle")||!strcmp(k,"payload_quarantined"))||(v&&(!strcmp(k,"publish_rc")||!strcmp(k,"rx_ready_rc"))))native_uncertain=1;
 return fd==compact_fd?trace_add(&trace,k,v):disk_record(fd,k,v);
}
static int trace_writer(void *ctx,const char *k,uint32_t v){return disk_record(*(SceUID*)ctx,k,v);}
static int trace_status;
static int flush_trace(void){if(compact_fd<0)return 1;if(trace.sealed)return trace_status;trace_status=trace_flush(&trace,trace_writer,&compact_fd);return trace_status;}
static uint32_t now_ms(void){return (uint32_t)((uint64_t)ksceKernelGetSystemTimeWide()/1000u);}
static int init(void *d,int arg){(void)arg;__atomic_add_fetch(&events[0],1,__ATOMIC_RELAXED);return d==desc&&__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)?0:(int)0x80010010u;}
static int stop(void *d,int arg){(void)d;(void)arg;__atomic_add_fetch(&events[1],1,__ATOMIC_RELAXED);return 0;}
static int kick(void *d,int arg){(void)arg;__atomic_add_fetch(&events[2],1,__ATOMIC_RELAXED);return d==desc&&__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)?0:(int)0x80010010u;}
static int mcast(void *d,const void *p,int n){(void)d;(void)p;(void)n;return 0;}
static int ioctl(void *d,uint32_t cmd,void *p,int n){(void)cmd;(void)p;(void)n;__atomic_add_fetch(&events[3],1,__ATOMIC_RELAXED);return d==desc&&__atomic_load_n(&admin_enabled,__ATOMIC_ACQUIRE)?0:(int)0x80010016u;}
static int source_ok(SceUID fd,const char *key,uint32_t fn,uint32_t nid){uint32_t found=0;SceKernelModuleName name={0};int rc=-1;if(fn&~1u)rc=ksceKernelGetModuleInfoMinByAddr(KERNEL_PID,(const void *)(uintptr_t)(fn&~1u),&found,NULL,&name);int ok=rc>=0&&found==nid&&!memcmp(name.s,"SceNetPs",9);return record(fd,key,ok)&&ok;}
static int quiet(void){for(unsigned i=0;i<4;i++)if(__atomic_load_n(&events[i],__ATOMIC_RELAXED))return 0;return 1;}
static int owned(uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){return cont&&desc[0x0d]==cont&&desc[D_ALLOC]==a&&desc[D_FREE]==f&&a!=f&&(a&~1u)!=(f&~1u)&&desc[D_TYPE]==5&&desc[D_MAX_MTU]==1500&&!memcmp(&desc[D_MAC],mac,6)&&(quiet()||(__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)&&re_stable(&driver_epoch,__atomic_load_n(&events[1],__ATOMIC_ACQUIRE))));}
typedef struct {SceUID fd;uint32_t requested,cont,a,f;const uint8_t *mac;unsigned map_count;} QueryContext;
/* Restrict to a live allocator-owned object. Do not interpret VA translation as an allocation bound. */
static int mapped(void *ctx,uintptr_t addr,uint32_t len){QueryContext *q=ctx;unsigned step=++q->map_count;int reason=0;uintptr_t pa=0;void *base=NULL;SceSize size=0;
 if(!span_ok(addr,len)||!owned(q->cont,q->a,q->f,q->mac))reason=1;
 else {SceUID a=ksceKernelFindMemBlockByAddr((const void *)addr,0),b=ksceKernelFindProcMemBlockByAddr(KERNEL_PID,(const void *)addr,0);if(a<0||a!=b)reason=2;
  else if(ksceKernelGetMemBlockBase(a,&base)<0||ksceKernelGetMemBlockAllocMapSize(a,&size)<0||!within_block(addr,len,(uintptr_t)base,size))reason=3;
  else if(ksceKernelFindMemBlockByAddr((const void *)(addr+len-1),0)!=a||ksceKernelFindProcMemBlockByAddr(KERNEL_PID,(const void *)(addr+len-1),0)!=a)reason=4;
  else if(ksceKernelVAtoPA((const void *)addr,&pa)<0||ksceKernelVAtoPA((const void *)(addr+len-1),&pa)<0)reason=5;
 }
 if(q->fd==compact_fd&&!reason)return 1;
 return record(q->fd,"map_step",step)&&record(q->fd,"map_reason",reason)&&!reason;
}
static int read_word(void *ctx,uintptr_t addr,uint32_t *v){QueryContext *q=ctx;if(!owned(q->cont,q->a,q->f,q->mac)||(q->fd!=compact_fd&&!record(q->fd,"metadata_read_attempt",1))||!mapped(ctx,addr,4))return 0;*v=*(volatile const uint32_t *)addr;return q->fd==compact_fd||record(q->fd,"metadata_read_returned",1);}
static int inspect(QueryContext *q,void *pkt,PayloadSpan *s){PmObservation o;int rc=packet_meta((uintptr_t)pkt,q->requested,mapped,read_word,q,&o);int ok=record(q->fd,"meta_status",rc)&&record(q->fd,"metadata_read_count",o.read_count);if(rc!=PM_OK)return 0;ok=record(q->fd,"packet_length",o.length)&&record(q->fd,"segment_span",o.segment_span)&&ok;if(!ok||o.length||o.segment_span)return 0;*s=(PayloadSpan){(uintptr_t)pkt,o.segment,o.data,q->requested};return 1;}
/* Type recognition and reference retention are distinct from heap object capacity. */
static int block_proof(SceUID fd,uintptr_t addr,uint32_t n,BlockProof *out){
 if(!span_ok(addr,n))return 0;
 SceUID uid=ksceKernelFindMemBlockByAddr((void *)addr,0);void *base=NULL;SceSize size=0;unsigned type=0;
 if(uid<0||ksceKernelFindProcMemBlockByAddr(KERNEL_PID,(void *)addr,0)!=uid||ksceKernelFindMemBlockByAddr((void *)(addr+n-1),0)!=uid||ksceKernelFindProcMemBlockByAddr(KERNEL_PID,(void *)(addr+n-1),0)!=uid)return 0;
 int br=ksceKernelGetMemBlockBase(uid,&base),sr=ksceKernelGetMemBlockAllocMapSize(uid,&size),tr=ksceKernelGetMemBlockType(uid,&type);
 *out=(BlockProof){uid,(uintptr_t)base,size,type};
 int ok=br==0&&sr==0&&tr==0&&proof_rw(out,addr,n);
 if(fd==compact_fd&&ok)return 1;
 return record(fd,"block_type_rc",tr)&&record(fd,"block_type",type)&&record(fd,"block_rw_proof",ok)&&ok;
}
#include "pa_contract.h"
static int pa_mode=-1;
static int os_pa(void *ctx,uintptr_t va,uintptr_t *out){(void)ctx;return ksceKernelVAtoPA((const void *)va,out);}
static int permission_control(SceUID fd){SceUID uid=ksceKernelAllocMemBlock("vt_payload40",SCE_KERNEL_MEMBLOCK_TYPE_KERNEL_RW,4096,NULL);if(!record(fd,"control_alloc_rc",uid<0?(uint32_t)uid:0)||uid<0){if(uid>=0)ksceKernelFreeMemBlock(uid);return 0;}
 void *p=NULL;BlockProof before={0},after={0};PAProof pa_before={0},pa_after={0};int calibrated=0;int ok=ksceKernelGetMemBlockBase(uid,&p)==0&&block_proof(fd,(uintptr_t)p,4096,&before)&&before.uid==uid&&before.base==(uintptr_t)p;
 if(ok)calibrated=pa_calibrate(os_pa,NULL,(uintptr_t)p,&pa_before);
 if(ok&&record(fd,"control_lock_attempt",1)){int rc=ksceKernelLockRangeProc(KERNEL_PID,p,4096);ok=record(fd,"control_lock_rc",rc)&&rc==0;if(rc>0){record(fd,"control_quarantined",1);return 0;}if(rc==0){ok=block_proof(fd,(uintptr_t)p,4096,&after)&&proof_same(&before,&after)&&ok;if(ok){calibrated=calibrated&&pa_calibrate(os_pa,NULL,(uintptr_t)p,&pa_after)&&pa_same(&pa_before,&pa_after);fill_pattern(p,4096,1);ok=match_pattern(p,4096,1);clear_pattern(p,4096);ok=cleared_pattern(p,4096)&&ok;}rc=ksceKernelUnlockRangeProc(KERNEL_PID,p,4096);if(rc!=0){record(fd,"control_unlock_rc",rc);record(fd,"control_quarantined",1);return 0;}ok=record(fd,"control_unlock_rc",rc)&&ok;}}
 else ok=0;
 int fr=ksceKernelFreeMemBlock(uid);
 if(ok&&fr==0&&calibrated)pa_mode=pa_before.mode;
 return record(fd,"control_pa_calibrated",pa_mode>=0)&&record(fd,"control_pa_mode",(uint32_t)pa_mode)&&record(fd,"control_free_rc",fr)&&fr==0&&ok;
}
static int same_span(const PayloadSpan *a,const PayloadSpan *b){return a->packet==b->packet&&a->segment==b->segment&&a->data==b->data&&a->size==b->size;}
static int payload_pair(SceUID fd,uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){
 packet_alloc_fn alloc=(packet_alloc_fn)(uintptr_t)a;packet_free_fn release=(packet_free_fn)(uintptr_t)f;
 void *p[2]={NULL,NULL};PayloadSpan spans[2]={{0}},after[2]={{0}};BlockProof proofs[2]={{0}};int locked[2]={0,0},quarantine=0,ok=0,wrote=0;const unsigned sizes[]={64,1434};
 for(unsigned i=0;i<2;i++){if(!owned(cont,a,f,mac)||!record(fd,"pair_alloc_bytes",sizes[i]))goto done;p[i]=alloc(desc,sizes[i],4);if(i&&p[i]&&p[0]==p[1]){quarantine=1;record(fd,"duplicate_handle",1);goto done;}if(!record(fd,"pair_alloc_nonnull",p[i]!=NULL)||!p[i])goto done;}
 for(unsigned i=0;i<2;i++){QueryContext q={fd,sizes[i],cont,a,f,mac,0};if(!inspect(&q,p[i],&spans[i]))goto done;}
 if(!record(fd,"pair_disjoint",isolated(&spans[0],&spans[1]))||!isolated(&spans[0],&spans[1]))goto done;
 {int types_ok=1;for(unsigned i=0;i<2;i++){int match=block_proof(fd,spans[i].data,sizes[i],&proofs[i]);types_ok=match&&types_ok;}if(!record(fd,"pair_type_gate",types_ok)||!types_ok)goto done;}
 for(unsigned i=0;i<2;i++){QueryContext q={fd,sizes[i],cont,a,f,mac,0};if(!mapped(&q,spans[i].data,sizes[i])||!record(fd,"payload_lock_attempt",i+1))goto unlock;int rc=ksceKernelLockRangeProc(KERNEL_PID,(void *)spans[i].data,sizes[i]);locked[i]=rc==0;if(rc>0)quarantine=1;if(!record(fd,"payload_lock_rc",rc)||rc!=0)goto unlock;}
 for(unsigned i=0;i<2;i++){BlockProof retained={0};QueryContext q={fd,sizes[i],cont,a,f,mac,0};if(!block_proof(fd,spans[i].data,sizes[i],&retained)||!proof_same(&proofs[i],&retained)||!inspect(&q,p[i],&after[i])||!same_span(&spans[i],&after[i]))goto unlock;}
 if(!record(fd,"retained_identity_gate",1)||!owned(cont,a,f,mac)||!record(fd,"payload_write_attempt",1))goto unlock;
 /* Experimental allocator length contract from reference driver; mapping alone is not a capacity proof. */
 wrote=1;fill_pattern((volatile uint8_t *)spans[0].data,64,1);fill_pattern((volatile uint8_t *)spans[1].data,1434,2);
 {int first=match_pattern((volatile const uint8_t *)spans[0].data,64,1),second=match_pattern((volatile const uint8_t *)spans[1].data,1434,2);ok=record(fd,"small_pattern_match",first)&&record(fd,"large_pattern_match",second)&&first&&second;}
 clear_pattern((volatile uint8_t *)spans[0].data,64);clear_pattern((volatile uint8_t *)spans[1].data,1434);
 {int cleared=cleared_pattern((volatile const uint8_t *)spans[0].data,64)&&cleared_pattern((volatile const uint8_t *)spans[1].data,1434);ok=record(fd,"payload_cleared",cleared)&&cleared&&ok;}
unlock:
 for(int i=1;i>=0;i--)if(locked[i]){int rc=ksceKernelUnlockRangeProc(KERNEL_PID,(void *)spans[i].data,sizes[i]);if(rc!=0)quarantine=1;ok=record(fd,"payload_unlock_rc",rc)&&rc==0&&ok;}
 if(wrote&&!quarantine){int stable=1;for(unsigned i=0;i<2;i++){QueryContext q={fd,sizes[i],cont,a,f,mac,0};if(!inspect(&q,p[i],&after[i])||!same_span(&spans[i],&after[i]))stable=0;}if(!stable)quarantine=1;ok=record(fd,"metadata_unchanged",stable)&&stable&&ok;}
done:
 if(quarantine){record(fd,"pair_quarantined",1);return 0;}
 unsigned released=0;for(int i=1;i>=0;i--)if(p[i]){release(desc,p[i]);released++;}
 return record(fd,"pair_free_returned",released)&&released==2&&ok;
}
typedef struct {uint32_t stop_ms,stop_calls,poll_ms,poll_calls,pull_ms,pull_calls,deq_ms,deq_calls,deq_empty,inspect_ms,sleep_ms,sleep_calls;} KProfile;
static KProfile kp;
typedef int (*rx_fn)(void *,void *);
typedef void *(*deq_fn)(void *);
typedef int (*event_fn)(void *,int,uint32_t,uint32_t,void *,uint32_t);
typedef struct {uintptr_t addr;unsigned size;BlockProof proof;int held;} Hold;
static int hold_span(SceUID fd,Hold *h,uintptr_t a,unsigned n,int *unsafe){
 h->addr=a;h->size=n;if(!block_proof(fd,a,n,&h->proof))return 0;
 int rc=ksceKernelLockRangeProc(KERNEL_PID,(void *)a,n);h->held=rc==0;if(rc>0)*unsafe=1;
 if(!record(fd,"io_lock_rc",rc)||rc!=0)return 0;
 BlockProof now={0};return block_proof(fd,a,n,&now)&&proof_same(&h->proof,&now);
}
static int release_holds(SceUID fd,Hold *h,unsigned n){
 int ok=1;while(n){Hold *v=&h[--n];if(v->held){int rc=ksceKernelUnlockRangeProc(KERNEL_PID,(void *)v->addr,v->size);ok=record(fd,"io_unlock_rc",rc)&&rc==0&&ok;v->held=0;}}return ok;
}
static int obs_same(const PmObservation *a,const PmObservation *b){return a->data==b->data&&a->segment==b->segment&&a->length==b->length&&a->segment_span==b->segment_span;}
static int io_meta(QueryContext *q,void *p,unsigned n,PmObservation *o){q->map_count=0;int rc=packet_meta((uintptr_t)p,n,mapped,read_word,q,o);return record(q->fd,"io_meta_status",rc)&&rc==PM_OK;}
extern unsigned vw_final_reason(uint32_t *,int *);
extern int vw_rx_prepare(void);
extern int vl_stopped(void);
static int inject_local(QueryContext *q,uint32_t rx,uint32_t ev,const uint8_t *frame,unsigned len){
 unsigned capacity=tf_capacity(len);
 if(!capacity||!frame||!owned(q->cont,q->a,q->f,q->mac)||desc[D_RX]!=rx||desc[D_EVENT]!=ev)return 0;
 SceUID fd=q->fd;uint32_t alloc_begin=now_ms();if(!record(fd,"rx_alloc_capacity",capacity))return 0;void *p=((packet_alloc_fn)(uintptr_t)q->a)(desc,capacity,4);if(!p)return 0;
 PmObservation o={0},now={0};Hold h[3]={{0}};int ok=0,unsafe=0,wrote=0;
 if(!io_meta(q,p,capacity,&o)||o.length||o.segment_span||o.data>UINT32_MAX-capacity)goto done;
 if(!hold_span(fd,&h[0],(uintptr_t)p,0x24,&unsafe)||!hold_span(fd,&h[1],o.segment,0x10,&unsafe)||!hold_span(fd,&h[2],o.data,capacity,&unsafe))goto done;
 if(!io_meta(q,p,capacity,&now)||!obs_same(&o,&now)||!owned(q->cont,q->a,q->f,q->mac)||desc[D_RX]!=rx||desc[D_EVENT]!=ev||!record(fd,"finalize_attempt",len))goto done;
 wrote=1;if(!tc_write((volatile uint8_t *)o.data,capacity,frame,len)){unsafe=1;goto done;}
 *(volatile uint32_t *)(o.segment+0xc)=(uint32_t)o.data+len;
 *(volatile uint32_t *)((uintptr_t)p+8)=len;
 if(!io_meta(q,p,capacity,&now)||now.data!=o.data||now.segment!=o.segment||now.length!=len||now.segment_span!=len){unsafe=1;goto done;}
 if(!tc_verify((volatile const uint8_t *)o.data,capacity,frame,len)){unsafe=1;goto done;}
 ok=record(fd,"finalize_verified",1);
done:
 if(!release_holds(fd,h,3))unsafe=1;
 if(unsafe||(!ok&&wrote)||!owned(q->cont,q->a,q->f,q->mac)){record(fd,"io_quarantined",1);return 0;}
 if(!ok||!owned(q->cont,q->a,q->f,q->mac)||desc[D_RX]!=rx||desc[D_EVENT]!=ev||!record(fd,"publish_attempt",1)){
  if(wrote){record(fd,"io_quarantined",1);return 0;}
  ((packet_free_fn)(uintptr_t)q->f)(desc,p);return 0;
 }
 /* Final readback/owner/freshness gate AFTER allocator and logging.
  * If a finalized packet cannot be proven safe, quarantine it exactly
  * as the original 40 code does for ambiguous ownership. */
 uint32_t age=0;int pin_rc=0;
 unsigned why=vw_final_reason(&age,&pin_rc);
 if(vl_stopped())why|=FR_IPC;
 if(!owned(q->cont,q->a,q->f,q->mac))why|=FR_DESC;
 if(desc[D_RX]!=rx)why|=FR_RX;
 if(desc[D_EVENT]!=ev)why|=FR_EVENT;
 if(!record(fd,"rx_alloc_ms",now_ms()-alloc_begin)||!record(fd,"final_scope_age",age)||!record(fd,"final_pin_rc",pin_rc))why|=FR_TRACE;
 if(!record(fd,"final_guard_reason",why))why|=FR_TRACE;
 if(why){record(fd,"final_guard_quarantine",1);return 0;}
 /* Reference ABI transfers ownership on RX call. Never free or access p after it. */
 int rc=((rx_fn)(uintptr_t)rx)(desc,p);int logged=record(fd,"publish_rc",rc);if(rc!=0||!logged){native_uncertain=1;return 0;}
 rc=((event_fn)(uintptr_t)ev)(desc,0,0,4,NULL,0);if(rc)native_uncertain=1;return record(fd,"rx_ready_rc",rc)&&rc==0;
}
static int dequeue_local(QueryContext *q,uint32_t deq,uint8_t *frame,unsigned *n){
 *n=0;if(!owned(q->cont,q->a,q->f,q->mac)||desc[D_DEQ]!=deq)return -1;
 uint32_t t=now_ms();void *p=((deq_fn)(uintptr_t)deq)(desc);kp.deq_ms+=now_ms()-t;kp.deq_calls++;if(!p){kp.deq_empty++;return 0;}uint32_t inspect_begin=now_ms();
 PmObservation o={0},now={0};Hold h={0};int ok=0,unsafe=0;
 if(io_meta(q,p,0,&o)&&hold_span(q->fd,&h,o.data,o.length,&unsafe)&&io_meta(q,p,0,&now)&&obs_same(&o,&now)){
  for(unsigned i=0;i<o.length;i++)frame[i]=((volatile const uint8_t *)o.data)[i];
  *n=o.length;ok=1;
 }
 if(!release_holds(q->fd,&h,1))unsafe=1;
 if(unsafe||!owned(q->cont,q->a,q->f,q->mac)){record(q->fd,"io_quarantined",1);return -1;}
 ((packet_free_fn)(uintptr_t)q->f)(desc,p);int logged=record(q->fd,"tx_free_returned",1);kp.inspect_ms+=now_ms()-inspect_begin;return ok&&logged?1:-1;
}

extern int vl_poll(void),vl_step(void),vl_stop(void),vl_stopped(void);
extern int vl_offer(const uint8_t *,size_t);
extern int vn_take_ip(uint32_t,uint8_t *,size_t,size_t *);
#include "stop-proof.h"
#include "tx_wake.h"
#include "flag_contract.h"
static void epoch_wipe(void *p,size_t n){volatile uint8_t *v=p;while(n--)*v++=0;}
#include "locked_read.h"
extern void dynamic_core_clear(void);
static ME edge;
static QueryContext q;
static uint32_t rx,deq,ev;
static SceUID thread=-1;
static unsigned state;static TxWake txwake;static unsigned tx_dequeues,tx_empty_checks,tx_skips;
static VNStop stop_proof;static FinalTx final_tx;static uint8_t final_frame[TF_MAX];
static uint64_t route_owner;
static VNScope scope;
static void *scope_ctx;
static const uint8_t lm[6]={2,0x56,0x54,0x30,1,1},pm[ME_N][6]={{2,0x56,0x54,0x30,2,1},{2,0x56,0x54,0x30,2,1},{2,0x56,0x54,0x30,2,1},{2,0x56,0x54,0x30,2,1},{2,0x56,0x54,0x30,2,1}};
static uint32_t peers[ME_N];
static unsigned peer_count;
static uint32_t own_ip;
static int own_thread(void){return thread>0&&ksceKernelGetThreadId()==thread;}
static RI initial_if;
static unsigned initial_if_ok,if_observation_fault;
typedef struct {unsigned stage,read_reason,type;int os_rc;unsigned flags_valid,flags_low,flags_second,flags_high,os_flags;} ResidentDiag;
static ResidentDiag rd_attach,rd_active,rd_idle,rd_current;
static RI active_if,retained_idle;
static unsigned active_if_ok;
/* Separate memory rejection categories from layout rejection. Never log
 * raw pointers, data words, UID or key material. */
static int rd_fail(unsigned reason,int rc){rd_current.read_reason=reason;rd_current.os_rc=rc;return 0;}
unsigned vn_resident_diag(unsigned phase,unsigned field){const ResidentDiag *d=phase==0?&rd_attach:phase==1?&rd_active:&rd_idle;switch(field){case 0:return d->stage;case 1:return d->read_reason;case 2:return d->type;case 3:return (unsigned)d->os_rc;case 4:return d->flags_valid;case 5:return d->flags_low;case 6:return d->flags_second;case 7:return d->flags_high;case 8:return d->os_flags;default:return 0;}}
unsigned vn_resident_active(void){return active_if_ok;}
/* The descriptor is resident. Use only the firmware-qualified attached
 * descriptor and its original immutable fields, never an address from user
 * space. The existing RW block proof and range retention are intentionally
 * strict; unknown block types or failed locks just reject the observation. */
static int resident_owned(void){return q.cont&&desc[0x0d]==q.cont&&desc[D_ALLOC]==q.a&&desc[D_FREE]==q.f&&desc[D_RX]==rx&&desc[D_DEQ]==deq&&desc[D_EVENT]==ev&&desc[D_TYPE]==5&&desc[D_MAX_MTU]==1500&&!memcmp(&desc[D_MAC],lm,6);}
static int resident_block(uintptr_t addr,uint32_t n,BlockProof *out){
 if(!span_ok(addr,n))return rd_fail(1,0);
 SceUID uid=ksceKernelFindMemBlockByAddr((void *)addr,0);void *base=NULL;SceSize size=0;unsigned type=0;
 if(uid<0)return rd_fail(2,uid);
 if(ksceKernelFindProcMemBlockByAddr(KERNEL_PID,(void *)addr,0)!=uid||ksceKernelFindMemBlockByAddr((void *)(addr+n-1),0)!=uid||ksceKernelFindProcMemBlockByAddr(KERNEL_PID,(void *)(addr+n-1),0)!=uid)return rd_fail(3,0);
 int rc=ksceKernelGetMemBlockBase(uid,&base);if(rc)return rd_fail(4,rc);
 rc=ksceKernelGetMemBlockAllocMapSize(uid,&size);if(rc)return rd_fail(5,rc);
 rc=ksceKernelGetMemBlockType(uid,&type);if(rc)return rd_fail(6,rc);
 rd_current.type=type;*out=(BlockProof){uid,(uintptr_t)base,size,type};
 if(!within_block(addr,n,(uintptr_t)base,size))return rd_fail(7,0);
 if(!proof_rw(out,addr,n))return rd_fail(8,0);
 return 1;
}
static int resident_word(void *ctx,uintptr_t a,uint32_t *out){(void)ctx;BlockProof before={0},after={0};uintptr_t pa=0,again=0;
 if(!own_thread()||!resident_owned())return rd_fail(9,0);
 if(!resident_block(a,4,&before))return 0;
 if(pa_mode<0)return rd_fail(22,0);
 int rc=pa_sample(os_pa,NULL,a,pa_mode,&pa);if(rc!=pa_mode)return rd_fail(LR_PRE_TRANSLATE,rc);
 rc=ksceKernelLockRangeProc(KERNEL_PID,(void *)a,4);if(rc){if(rc>0)native_uncertain=1;return rd_fail(11,rc);}
 int ok=0;
 if(!resident_owned())rd_fail(LR_OWNER,0);
 else if(resident_block(a,4,&after)){
  LRProof p={before.uid,before.base,before.size,before.type},q={after.uid,after.base,after.size,after.type};
  unsigned reason=lr_compare(&p,&q);
  if(reason)rd_fail(reason,0);
  else{
   int tr=pa_sample(os_pa,NULL,a,pa_mode,&again);
   reason=tr!=pa_mode?LR_TRANSLATE:pa!=again?LR_PHYSICAL:0;
   if(reason)rd_fail(reason,tr);
   else ok=1;
  }
 }
 if(!ok&&!rd_current.read_reason)rd_fail(12,0);
 uint32_t value=0;if(ok)value=*(volatile const uint32_t *)a;
 rc=ksceKernelUnlockRangeProc(KERNEL_PID,(void *)a,4);if(rc){native_uncertain=1;return rd_fail(13,rc);}
 if(ok&&resident_owned()){*out=value;return 1;}if(ok)rd_fail(9,0);return 0;
}
static unsigned resident_read(RI *out,uint32_t expected,FlagObservation *obs){if(!own_thread()||!resident_owned())return RD_OWNER;unsigned rc=rf_capture(resident_word,NULL,(uintptr_t)desc,q.cont,expected,out,obs);return rc?rc:resident_owned()?RD_OK:RD_OWNER;}
static unsigned resident_pair(RI *out,unsigned idx,int up,uint32_t expected,ResidentDiag *diag){RI a={0},b={0};FlagObservation x={0},y={0};rd_current=(ResidentDiag){0};
 unsigned rc=resident_read(&a,expected,&x);if(!rc)rc=resident_read(&b,expected,&y);if(!rc)rc=rf_pair(&a,&b,&x,&y,idx,up);
 rd_current.flags_valid=x.valid|(y.valid<<1);rd_current.flags_low=x.raw&0xffffu;rd_current.flags_second=y.raw&0xffffu;
 rd_current.flags_high=(x.raw>UINT16_MAX)|((y.raw>UINT16_MAX)<<1);rd_current.os_flags=expected;
 rd_current.stage=rc;*diag=rd_current;if(!rc)*out=a;return !rc;
}
/* Called once after the independent route scope succeeds, before the
 * packet pump starts. A rejection is diagnostic only unless a retained
 * memory lock could not be released. */
void vn_resident_check_active(unsigned idx){
 if(idx&&own_thread()&&state==4&&!native_uncertain){
  active_if_ok=resident_pair(&active_if,idx,1,0,&rd_active);
  if(active_if_ok&&re_live(&driver_epoch,idx,__atomic_load_n(&events[1],__ATOMIC_ACQUIRE)))active_if_ok=0;
 }
}
unsigned vn_resident_idle(unsigned idx,unsigned os_flags){RI a={0};
 if(!own_thread()||state!=6||!vn_quiesced()||!idx||!vi_down_verified(0x8802u,os_flags))return 0;
 uint32_t stop_before=__atomic_load_n(&events[1],__ATOMIC_ACQUIRE),kick_before=__atomic_load_n(&events[2],__ATOMIC_ACQUIRE);
 if(stop_before==driver_epoch.stop_base||!resident_pair(&a,idx,0,os_flags,&rd_idle)||native_uncertain||stop_before!=__atomic_load_n(&events[1],__ATOMIC_ACQUIRE)||kick_before!=__atomic_load_n(&events[2],__ATOMIC_ACQUIRE)){if_observation_fault=1;return 0;}
 if(!initial_if_ok||!ri_idle(&initial_if,&a,&a,idx)||!active_if_ok||!ri_same(&active_if,&a)){if_observation_fault=1;re_quarantine(&driver_epoch);return 0;}
 if(re_idle(&driver_epoch,idx,os_flags,stop_before,1)){if_observation_fault=1;return 0;}
 retained_idle=a;return 1;
}
/* Old owner is already quiesced. Re-notify only the retained owned
 * descriptor, without enabling data, changing flags or draining TX. */
#include "wake_relink.h"
extern int vt_sleep_relink_sample(uint32_t *,uint32_t *,uint32_t *);
extern unsigned vt_sleep_event(void);
extern int vt_sleep_inspect(void);
static uint32_t wake_link_attempt;
static int wake_pair(unsigned index,RI *a,RI *b){
 FlagObservation x={0},y={0};rd_current=(ResidentDiag){0};
 return own_thread()&&state==6&&vn_quiesced()&&initial_if_ok&&active_if_ok&&!if_observation_fault&&
  resident_owned()&&!scope&&!scope_ctx&&__atomic_load_n(&admin_enabled,__ATOMIC_ACQUIRE)&&
  !resident_read(a,0,&x)&&!resident_read(b,0,&y)&&x.valid&&y.valid&&x.raw==y.raw&&
  ri_same(a,b)&&ri_same(a,&active_if)&&ri_same(a,&initial_if)&&a->index==index&&!native_uncertain;
}
static unsigned wake_relink_impl(unsigned index){
 uint32_t w=0,o=0,f=0,w2=0,o2=0,f2=0;RI a={0},b={0};
 if(!index||!vt_sleep_relink_sample(&w,&o,&f)||!wake_pair(index,&a,&b)||
    !vt_sleep_relink_sample(&w2,&o2,&f2)||w!=w2||o!=o2||f!=f2)return WL_SKIP;
 if(a.flags==b.flags&&a.flags==f&&vi_down_verified(initial_if.flags,a.flags)&&
    resident_owned()&&vt_sleep_inspect()&&vt_sleep_event()==w)return WL_ALREADY_DOWN;
 unsigned action=wl_decide(w,o,wake_link_attempt,1,a.flags,b.flags,f);
 if(action!=WL_LINK)return action;
 if(!resident_owned()||!vt_sleep_inspect()||vt_sleep_event()!=w)return WL_SKIP;
 wake_link_attempt=w; /* one attempt per generation, even if call fails */
 int rc=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);
 if(rc)return WL_EVENT_FAILED;
 /* net_ps applies notification asynchronously. No packet dequeue or
  * reopening of the old transport; require readback before route work. */
 for(unsigned i=0;i<20;i++){
  if(!vt_sleep_inspect()||vt_sleep_event()!=w)return WL_UNVERIFIED;
  if(wake_pair(index,&a,&b)&&wl_ready(a.flags)&&a.flags==b.flags&&vt_sleep_event()==w)return WL_SENT;
  if(native_uncertain)return WL_UNVERIFIED;
  ksceKernelDelayThread(50000);
 }
 return WL_UNVERIFIED;
}
extern uint32_t vt_sleep_refresh_begin(void);
extern void vt_sleep_refresh_end(uint32_t);
unsigned vn_wake_relink(unsigned index){
 uint32_t w=vt_sleep_refresh_begin(),a=0,b=0,c=0;
 if(!w)return WL_SKIP;
 unsigned result=WL_SAMPLE_TIMEOUT;
 for(unsigned i=0;i<60;i++){
  if(vt_sleep_event()!=w||!vt_sleep_inspect())break;
  if(vt_sleep_relink_sample(&a,&b,&c)){result=wake_relink_impl(index);break;}
  ksceKernelDelayThread(100000);
 }
 vt_sleep_refresh_end(w);return result;
}
#include "native_probe.inc"
unsigned vn_resident_fault(void){return if_observation_fault;}
unsigned vn_resident_uncertain(void){return native_uncertain;}
unsigned vn_resident_initial(void){return initial_if_ok;}
static int native_owned(void){return owned(q.cont,q.a,q.f,q.mac)&&desc[D_RX]==rx&&desc[D_DEQ]==deq&&desc[D_EVENT]==ev;}
static uint64_t time64(void){return (uint64_t)ksceKernelGetSystemTimeWide()/1000u;}
/* state 1 attempted, 2 allocator proven, 3 configured, 4 link event,
   5 data, 6 stopped. No rearm after any attach attempt. */
int vn_prepare(int fd){
 if(state||fd<0||re_first(&driver_epoch,__atomic_load_n(&events[1],__ATOMIC_ACQUIRE)))return EINVAL;
 state=1;thread=ksceKernelGetThreadId();if(thread<=0)return EIO;
 SceKernelFwInfo fw={0};fw.size=sizeof fw;uintptr_t entry=0;uint32_t nid=0;SceKernelModuleName name={0};
 int fr=ksceKernelGetSystemSwVersion(&fw),er=module_get_export_func(KERNEL_PID,"SceNetPs",0xB2A5C920u,0x1ABF937Du,&entry),mr=-1;
 if(er>=0&&entry&&(entry&~(uintptr_t)1))mr=ksceKernelGetModuleInfoMinByAddr(KERNEL_PID,(const void *)(entry&~(uintptr_t)1),&nid,NULL,&name);
 if(fr<0||!eligible(fw.version,nid,mr>=0&&!memcmp(name.s,"SceNetPs",9),er>=0&&entry!=0)||!record(fd,"identity_gate",1))return EIO;
 desc[D_INIT]=(uintptr_t)init;desc[D_STOP]=(uintptr_t)stop;desc[D_KICK]=(uintptr_t)kick;desc[D_MCAST]=(uintptr_t)mcast;desc[D_IOCTL]=(uintptr_t)ioctl;desc[D_TYPE]=5;memcpy(&desc[D_MAC],lm,6);desc[D_MAX_MTU]=1500;desc[D_SOFTC]=(uintptr_t)events;
 int rc=((int (*)(void *))entry)(desc);if(!record(fd,"attach_result",rc)||rc)return EIO;
 q=(QueryContext){fd,64,desc[0x0d],desc[D_ALLOC],desc[D_FREE],lm,0};rx=desc[D_RX];deq=desc[D_DEQ];ev=desc[D_EVENT];
 if(!native_owned()||!quiet()||!rx||!deq||!ev||rx==deq||rx==ev||deq==ev||!source_ok(fd,"alloc_module_match",q.a,nid)||!source_ok(fd,"free_module_match",q.f,nid)||!source_ok(fd,"rx_module_match",rx,nid)||!source_ok(fd,"deq_module_match",deq,nid)||!source_ok(fd,"event_module_match",ev,nid)||!permission_control(fd)||!payload_pair(fd,q.cont,q.a,q.f,lm)||!native_owned()||!quiet())return EIO;
 compact_fd=fd;state=2;initial_if_ok=resident_pair(&initial_if,0,0,0,&rd_attach);
 return !native_uncertain&&record(fd,"allocator_ready",1)?0:EIO;
}
/* Internal adapter for a new epoch, not an exported syscall. Caller must
 * have independently joined the old worker and retired the old session,
 * and is responsible for authorizing a new transport. Never call attach. */
static unsigned native_guard_fault;
int vn_prepare_resident(int fd,unsigned index,unsigned expected_flags){
 if(state!=6||fd<0||native_uncertain||if_observation_fault||!trace.sealed||!trace_status||
    !vns_quiesced(&stop_proof)||edge.active||scope||scope_ctx||
    __atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)||__atomic_load_n(&admin_enabled,__ATOMIC_ACQUIRE)||
    driver_epoch.state!=RE_IDLE||driver_epoch.index!=index||driver_epoch.idle_flags!=expected_flags||
    !resident_owned())return ESTALE;
 thread=ksceKernelGetThreadId();if(thread<=0)return EIO;
 RI observed={0};ResidentDiag d={0};
 if(!resident_pair(&observed,index,0,expected_flags,&d)||!ri_same(&retained_idle,&observed)||
    retained_idle.flags!=observed.flags||native_uncertain||
    re_resume(&driver_epoch,index,expected_flags,__atomic_load_n(&events[1],__ATOMIC_ACQUIRE),1)){
  re_quarantine(&driver_epoch);return ESTALE;
 }
 /* Only session-owned state is recycled. Keep desc, allocator, callback
  * counters, and net_ps packet ownership untouched for the entire boot. */
 epoch_wipe(&edge,sizeof edge);epoch_wipe(&txwake,sizeof txwake);
 epoch_wipe(&stop_proof,sizeof stop_proof);epoch_wipe(&final_tx,sizeof final_tx);epoch_wipe(&trace,sizeof trace);
 epoch_wipe(&kp,sizeof kp);epoch_wipe(&active_if,sizeof active_if);
 epoch_wipe(&rd_active,sizeof rd_active);epoch_wipe(&rd_idle,sizeof rd_idle);
 trace_status=0;tx_dequeues=tx_empty_checks=tx_skips=0;active_if_ok=0;
 route_owner=0;own_ip=0;memset(peers,0,sizeof peers);peer_count=0;q.fd=fd;q.map_count=0;
 compact_fd=fd;initial_if=observed;initial_if_ok=1;rd_attach=d;native_guard_fault=0;state=2;
 return record(fd,"resident_reuse",1)?0:EIO;
}
int vn_config(void){if(!own_thread()||state!=2||!resident_owned()||
 !re_stable(&driver_epoch,__atomic_load_n(&events[1],__ATOMIC_ACQUIRE))||
 (driver_epoch.epoch==1&&!quiet())){return EIO;}
 __atomic_store_n(&admin_enabled,1,__ATOMIC_RELEASE);__atomic_store_n(&io_enabled,1,__ATOMIC_RELEASE);state=3;return 0;}
int vn_link(void){if(!own_thread()||state!=3||!native_owned())return EIO;int rc=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);if(!record(q.fd,"link_event_rc",rc)||rc)return EIO;state=4;return 0;}
unsigned vn_guard_fault(void){return native_guard_fault;}
extern int vt_sleep_live(void),vt_sleep_inspect(void);
static int guard(void *ctx,uint64_t owner){(void)ctx;if(!vt_sleep_live())return 0;
 unsigned why=0;if(!own_thread()||state!=5||owner!=route_owner)why=1;
 else if(vl_stopped())why=2;else if(!native_owned())why=3;else if(!scope||!scope(scope_ctx,owner))why=4;
 else if(vl_stopped())why=5;else if(!native_owned())why=6;
 if(!vt_sleep_live())return 0;
 if(why&&!native_guard_fault)native_guard_fault=why;
 return !why;
}
static uint32_t kick_count(void){return __atomic_load_n(&events[2],__ATOMIC_ACQUIRE);}
static int pull(void *ctx,uint8_t *p,size_t cap,size_t *n){(void)ctx;*n=0;if(cap<TF_MAX||!guard(NULL,route_owner))return EIO;
 int next=tw_begin(&txwake,kick_count());if(next==TW_WAIT){tx_skips++;return EAGAIN;}if(next!=TW_PULL)return EIO;
 unsigned z=0;int r=dequeue_local(&q,deq,p,&z);if(tw_end(&txwake,kick_count(),r)==TW_FAIL)return EIO;
 if(!r){tx_empty_checks++;return EAGAIN;}tx_dequeues++;*n=z;return 0;}
static int inject(void *ctx,const uint8_t *p,size_t n){(void)ctx;if(!guard(NULL,route_owner)||!tf_capacity(n))return EIO;
 int rc=vw_rx_prepare();if(!record(q.fd,"rx_prepare_rc",rc)||rc||vl_stopped()||!native_owned())return EIO;
 return inject_local(&q,rx,ev,p,(unsigned)n)?0:EIO;}
static int offer(void *ctx,const uint8_t *p,size_t n){(void)ctx;return guard(NULL,route_owner)?vl_offer(p,n):EIO;}
static int take(void *ctx,unsigned i,uint8_t *p,size_t cap,size_t *n){(void)ctx;*n=0;if(i>=peer_count||!guard(NULL,route_owner))return EIO;return vn_take_ip(peers[i],p,cap,n);}
int vn_start_network(uint64_t owner,uint32_t local,const uint32_t *ips,unsigned count,VNScope check,void *ctx){
 if((local&0xffc00000u)!=0x64400000u||!ips||!count||count>ME_N)return EINVAL;
 for(unsigned i=0;i<count;i++){
  if((ips[i]&0xffc00000u)!=0x64400000u||ips[i]==local)return EINVAL;
  for(unsigned j=0;j<i;j++)if(ips[i]==ips[j])return EINVAL;
 }
 if(!own_thread()||state!=4||!owner||!check||vl_stopped()||!native_owned())return EIO;
 own_ip=local;memset(peers,0,sizeof peers);memcpy(peers,ips,count*sizeof *ips);peer_count=count;
 route_owner=owner;scope=check;scope_ctx=ctx;tw_start(&txwake,kick_count());state=5;
 MEIO io={NULL,guard,pull,inject,offer,take};
 int rc=me_start_count(&edge,&io,owner,own_ip,lm,peers,pm,count,time64());if(rc)(void)vn_stop();return rc;
}
extern int vl_cancel_pending(void);
int vn_cancel_pending(void){
 if(!guard(NULL,route_owner))return ESTALE;
 int rc=vl_cancel_pending();if(rc)return rc;
 return me_cancel_pending(&edge);
}
int vn_step(void){if(!vt_sleep_live())return EAGAIN;if(!own_thread()||state!=5)return EIO;if(!guard(NULL,route_owner)){if(!vt_sleep_live())return EAGAIN;(void)vn_stop();return EIO;}int rc=vl_step();if(!vt_sleep_live())return EAGAIN;if(rc==EBUSY||rc==EAGAIN)return rc;if(!rc)rc=me_step(&edge,time64());if(!vt_sleep_live())return EAGAIN;if(rc){(void)vn_stop();return rc;}return 0;}
int vn_stop(void){if(!vt_sleep_inspect())return EBUSY;if(!own_thread()||!state)return EIO;state=6;__atomic_store_n(&io_enabled,0,__ATOMIC_RELEASE);if(compact_fd>=0&&!trace.sealed){record(compact_fd,"edge_high_a",edge.peer[0].high);
 record(q.fd,"edge_high_b",edge.peer[1].high);
 record(q.fd,"edge_wait_a",edge.peer[0].waits);
 record(q.fd,"edge_wait_b",edge.peer[1].waits);
 record(q.fd,"edge_paused",edge.paused);
 record(q.fd,"edge_stop_fault",edge.fault);
 record(q.fd,"edge_stop_reject",edge.reject_reason);
 record(q.fd,"tx_kicks",kick_count());record(q.fd,"tx_dequeues",tx_dequeues);record(q.fd,"tx_empty_checks",tx_empty_checks);record(q.fd,"tx_skips",tx_skips);record(q.fd,"tx_empty_observed",tw_observed_empty(&txwake,kick_count()));record(q.fd,"tx_wake_fault",txwake.fault);}
 me_stop(&edge);scope=NULL;scope_ctx=NULL;int rc=vns_stop(&stop_proof,vl_stop,dynamic_core_clear);if(!rc&&!flush_trace())return EIO;return rc;}
/* Admin callback remains available only through verified route/address/
 * flag restoration. No payload operation is allowed after vn_stop. */
void vn_admin_retire(void){__atomic_store_n(&admin_enabled,0,__ATOMIC_RELEASE);}
/* Unarmed failure: disable callbacks but never authorize unload. */
void vn_quarantine(void){if(own_thread()){__atomic_store_n(&io_enabled,0,__ATOMIC_RELEASE);state=6;native_uncertain=1;vn_admin_retire();}}
int vn_quiesced(void){return own_thread()&&state==6&&!native_uncertain&&vns_quiesced(&stop_proof)&&!edge.active&&!__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE);}

#include "drain42.h"
extern int vl_snapshot(V42Snapshot *);extern unsigned vl_drain_mask(void);
static unsigned drain_native_mask;
unsigned vn_drain_mask(void){return drain_native_mask;}
int vn_snapshot(V42Snapshot *s,int *idle){
 if(!s||!idle)return EINVAL;
 *idle=0;drain_native_mask=0;memset(s,0,sizeof *s);
 if(!guard(NULL,route_owner)||edge.fault||edge.count!=peer_count)return ESTALE;
 int tx_idle=tw_observed_empty(&txwake,kick_count()),edge_idle=me_idle(&edge);*idle=tx_idle&&edge_idle;
 if(!tx_idle)drain_native_mask|=1;
 if(!edge_idle)drain_native_mask|=2;
 int rc=vl_snapshot(s);drain_native_mask|=vl_drain_mask();if(rc){drain_native_mask|=0x100;return rc;}
 if(s->count!=peer_count)return ESTALE;
 for(unsigned i=0;i<peer_count;i++){
  s->offered[i]=edge.peer[i].offered;
  s->injected[i]=edge.peer[i].injected+edge.peer[i].arp;
  s->dropped[i]=edge.peer[i].dropped;
 }
 s->rejected=edge.rejected;s->policy_drops=edge.policy_drops;s->cancelled_edge=edge.cancelled;
 return guard(NULL,route_owner)?0:ESTALE;
}

/* A previously empty native TX queue is not a fresh observation. After
 * the launcher has frozen, check it once more on the sole native worker.
 * Late work is a failed diagnostic, never silently counted as success.
 * dequeue_local retains its existing ownership and quarantine checks.
 * No claim that the queue cannot refill after the final observation. */
static int ft_live(void *ctx){(void)ctx;return guard(NULL,route_owner);}
static uint32_t ft_kicks(void *ctx){(void)ctx;return kick_count();}
static int ft_dequeue(void *ctx){(void)ctx;unsigned n=0;int r=dequeue_local(&q,deq,final_frame,&n);
 epoch_wipe(final_frame,sizeof final_frame);if(!r)tx_empty_checks++;else if(r==1)tx_dequeues++;return r;}
int vn_late_empty(void){FinalTxOps ops={NULL,ft_live,ft_kicks,ft_dequeue};return ft_check(&final_tx,&txwake,&ops);}
unsigned vn_final_tx(unsigned field){switch(field){case 0:return final_tx.attempted;case 1:return final_tx.empty;case 2:return final_tx.late;case 3:return final_tx.changed;case 4:return final_tx.fault;default:return 0;}}
static unsigned vn_boundary(unsigned accepted_fault){return own_thread()&&state==6&&driver_epoch.state==RE_IDLE&&
 !native_uncertain&&!if_observation_fault&&native_guard_fault==accepted_fault&&resident_owned()&&
 !__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)&&!__atomic_load_n(&admin_enabled,__ATOMIC_ACQUIRE)&&
 !edge.active&&trace.sealed&&trace_status&&vns_quiesced(&stop_proof)&&!scope&&!scope_ctx&&
 __atomic_load_n(&events[1],__ATOMIC_ACQUIRE)==driver_epoch.stop_base;}
unsigned vn_resident_boundary(void){return vn_boundary(0);}
unsigned vn_scope_retired_boundary(void){return vn_boundary(4);}
typedef struct {uint64_t owner;VNScope verify;void *ctx;} ResumeScope;
static int resume_live(void *v){ResumeScope *s=v;return own_thread()&&state==4&&active_if_ok&&!native_uncertain&&native_owned()&&s->verify(s->ctx,s->owner)&&native_owned();}
int vn_resume_flush(uint64_t owner,VNScope verify,void *ctx){
 if(driver_epoch.epoch==1)return 0;
 if(!verify||!owner)return EINVAL;
 ResumeScope sc={owner,verify,ctx};RBFlushOps ops={&sc,resume_live,ft_kicks,ft_dequeue};unsigned dropped=0;
 int rc=rb_flush(&ops,&dropped);
 return record(q.fd,"resume_tx_discarded",dropped)&&record(q.fd,"resume_tx_rc",rc)?rc:EIO;
}

/* Only the independently joined worker's serialized recovery controller
 * calls this. Preserve native thread affinity after a read-only sample. */
int vn_recovery_observe(unsigned index){
 if(state!=6||!index||native_uncertain||if_observation_fault||!initial_if_ok||!active_if_ok||
    !vns_quiesced(&stop_proof)||edge.active||scope||scope_ctx||
    __atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)||__atomic_load_n(&admin_enabled,__ATOMIC_ACQUIRE)||!resident_owned())return 0;
 SceUID previous=thread;thread=ksceKernelGetThreadId();RI a={0};ResidentDiag d={0};
 int ok=thread>0&&resident_pair(&a,index,1,0,&d)&&ri_same(&a,&active_if)&&ri_same(&a,&initial_if)&&!native_uncertain;
 thread=previous;return ok;
}

int vn_recovery_observe_idle(unsigned index){
 if(state!=6||!index||native_uncertain||if_observation_fault||!initial_if_ok||!active_if_ok||
    !vns_quiesced(&stop_proof)||edge.active||scope||scope_ctx||__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)||__atomic_load_n(&admin_enabled,__ATOMIC_ACQUIRE)||!resident_owned())return 0;
 SceUID previous=thread;thread=ksceKernelGetThreadId();RI a={0};ResidentDiag d={0};
 int ok=thread>0&&(resident_pair(&a,index,0,0x8802,&d)||(!native_uncertain&&resident_pair(&a,index,0,0x8c02,&d)))&&ri_same(&a,&active_if)&&ri_same(&a,&initial_if)&&!native_uncertain;
 thread=previous;return ok;
}

/* Called solely on the paused native worker after two independently
 * matching native/Shell samples. Discard pre-wake edge/firmware TX,
 * retain descriptor and crypto epoch. No new native ownership. */
static int resume_discard_live(void *v){uint32_t w=*(uint32_t *)v;return own_thread()&&state==5&&vt_sleep_inspect()&&!vt_sleep_live()&&vt_sleep_event()==w&&native_owned()&&!native_uncertain&&!vl_stopped();}
int vn_resume_payload(uint32_t w,unsigned index){
 if(!own_thread()||state!=5||!index||index!=driver_epoch.index||driver_epoch.state!=RE_LIVE||!vt_sleep_inspect()||vt_sleep_live()||vt_sleep_event()!=w||native_uncertain||if_observation_fault||native_guard_fault||!edge.active||edge.fault||edge.closing||!resident_owned())return 0;
 uint32_t stops=__atomic_load_n(&events[1],__ATOMIC_ACQUIRE);
 if(stops<driver_epoch.stop_base)return 0;
 /* A firmware stop notification across a confirmed wake is not a
  * descriptor destruction. The worker just proved exact flags/index. */
 driver_epoch.stop_base=stops;
 if(!resume_discard_live(&w))return 0;
 for(unsigned i=0;i<edge.count;i++){if(edge.peer[i].count>ME_DEPTH)return 0;edge.cancelled+=edge.peer[i].count;epoch_wipe(edge.peer[i].queue,sizeof edge.peer[i].queue);edge.peer[i].head=edge.peer[i].count=0;}
 epoch_wipe(edge.frame,sizeof edge.frame);epoch_wipe(edge.ip,sizeof edge.ip);edge.last=time64();
 RBFlushOps ops={&w,resume_discard_live,ft_kicks,ft_dequeue};unsigned dropped=0;
 if(rb_flush(&ops,&dropped)||!resume_discard_live(&w))return 0;
 tw_start(&txwake,kick_count());return resume_discard_live(&w);
}
