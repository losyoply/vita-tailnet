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
extern int module_get_export_func(SceUID,const char *,uint32_t,uint32_t,uintptr_t *);
static uint32_t desc[D_WORDS] __attribute__((aligned(16)));
static volatile unsigned events[4];
static unsigned io_enabled;
static SceUID compact_fd=-1;
static Trace trace;static unsigned native_uncertain;
static int disk_record(SceUID fd,const char *k,uint32_t v){char b[64];unsigned n=field(b,k,v);return ksceIoWrite(fd,b,n)==(int)n;}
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
static int ioctl(void *d,uint32_t cmd,void *p,int n){(void)cmd;(void)p;(void)n;__atomic_add_fetch(&events[3],1,__ATOMIC_RELAXED);return d==desc&&__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)?0:(int)0x80010016u;}
static int source_ok(SceUID fd,const char *key,uint32_t fn,uint32_t nid){uint32_t found=0;SceKernelModuleName name={0};int rc=-1;if(fn&~1u)rc=ksceKernelGetModuleInfoMinByAddr(KERNEL_PID,(const void *)(uintptr_t)(fn&~1u),&found,NULL,&name);int ok=rc>=0&&found==nid&&!memcmp(name.s,"SceNetPs",9);return record(fd,key,ok)&&ok;}
static int quiet(void){for(unsigned i=0;i<4;i++)if(__atomic_load_n(&events[i],__ATOMIC_RELAXED))return 0;return 1;}
static int owned(uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){return cont&&desc[0x0d]==cont&&desc[D_ALLOC]==a&&desc[D_FREE]==f&&a!=f&&(a&~1u)!=(f&~1u)&&desc[D_TYPE]==5&&desc[D_MAX_MTU]==1500&&!memcmp(&desc[D_MAC],mac,6)&&(quiet()||(__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)&&!__atomic_load_n(&events[1],__ATOMIC_RELAXED)));}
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
static int permission_control(SceUID fd){SceUID uid=ksceKernelAllocMemBlock("vt_payload40",SCE_KERNEL_MEMBLOCK_TYPE_KERNEL_RW,4096,NULL);if(!record(fd,"control_alloc_rc",uid<0?(uint32_t)uid:0)||uid<0){if(uid>=0)ksceKernelFreeMemBlock(uid);return 0;}
 void *p=NULL;BlockProof before={0},after={0};int ok=ksceKernelGetMemBlockBase(uid,&p)==0&&block_proof(fd,(uintptr_t)p,4096,&before)&&before.uid==uid&&before.base==(uintptr_t)p;
 if(ok&&record(fd,"control_lock_attempt",1)){int rc=ksceKernelLockRangeProc(KERNEL_PID,p,4096);ok=record(fd,"control_lock_rc",rc)&&rc==0;if(rc>0){record(fd,"control_quarantined",1);return 0;}if(rc==0){ok=block_proof(fd,(uintptr_t)p,4096,&after)&&proof_same(&before,&after)&&ok;if(ok){fill_pattern(p,4096,1);ok=match_pattern(p,4096,1);clear_pattern(p,4096);ok=cleared_pattern(p,4096)&&ok;}rc=ksceKernelUnlockRangeProc(KERNEL_PID,p,4096);if(rc!=0){record(fd,"control_unlock_rc",rc);record(fd,"control_quarantined",1);return 0;}ok=record(fd,"control_unlock_rc",rc)&&ok;}}
 else ok=0;
 int fr=ksceKernelFreeMemBlock(uid);return record(fd,"control_free_rc",fr)&&fr==0&&ok;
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
extern void dynamic_core_clear(void);
static ME edge;
static QueryContext q;
static uint32_t rx,deq,ev;
static SceUID thread=-1;
static unsigned state,last_native_empty;
static VNStop stop_proof;
static uint64_t route_owner;
static VNScope scope;
static void *scope_ctx;
static const uint8_t lm[6]={2,0x56,0x54,0x30,1,1},pm[2][6]={{2,0x56,0x54,0x30,2,1},{0}};
static uint32_t peers[2];
static uint32_t own_ip;
static int own_thread(void){return thread>0&&ksceKernelGetThreadId()==thread;}
static int native_owned(void){return owned(q.cont,q.a,q.f,q.mac)&&desc[D_RX]==rx&&desc[D_DEQ]==deq&&desc[D_EVENT]==ev;}
static uint64_t time64(void){return (uint64_t)ksceKernelGetSystemTimeWide()/1000u;}
/* state 1 attempted, 2 allocator proven, 3 configured, 4 link event,
   5 data, 6 stopped. No rearm after any attach attempt. */
int vn_prepare(int fd){
 if(state||fd<0)return EINVAL;
 state=1;thread=ksceKernelGetThreadId();if(thread<=0)return EIO;
 SceKernelFwInfo fw={0};fw.size=sizeof fw;uintptr_t entry=0;uint32_t nid=0;SceKernelModuleName name={0};
 int fr=ksceKernelGetSystemSwVersion(&fw),er=module_get_export_func(KERNEL_PID,"SceNetPs",0xB2A5C920u,0x1ABF937Du,&entry),mr=-1;
 if(er>=0&&entry&&(entry&~(uintptr_t)1))mr=ksceKernelGetModuleInfoMinByAddr(KERNEL_PID,(const void *)(entry&~(uintptr_t)1),&nid,NULL,&name);
 if(fr<0||!eligible(fw.version,nid,mr>=0&&!memcmp(name.s,"SceNetPs",9),er>=0&&entry!=0)||!record(fd,"identity_gate",1))return EIO;
 desc[D_INIT]=(uintptr_t)init;desc[D_STOP]=(uintptr_t)stop;desc[D_KICK]=(uintptr_t)kick;desc[D_MCAST]=(uintptr_t)mcast;desc[D_IOCTL]=(uintptr_t)ioctl;desc[D_TYPE]=5;memcpy(&desc[D_MAC],lm,6);desc[D_MAX_MTU]=1500;desc[D_SOFTC]=(uintptr_t)events;
 int rc=((int (*)(void *))entry)(desc);if(!record(fd,"attach_result",rc)||rc)return EIO;
 q=(QueryContext){fd,64,desc[0x0d],desc[D_ALLOC],desc[D_FREE],lm,0};rx=desc[D_RX];deq=desc[D_DEQ];ev=desc[D_EVENT];
 if(!native_owned()||!quiet()||!rx||!deq||!ev||rx==deq||rx==ev||deq==ev||!source_ok(fd,"alloc_module_match",q.a,nid)||!source_ok(fd,"free_module_match",q.f,nid)||!source_ok(fd,"rx_module_match",rx,nid)||!source_ok(fd,"deq_module_match",deq,nid)||!source_ok(fd,"event_module_match",ev,nid)||!permission_control(fd)||!payload_pair(fd,q.cont,q.a,q.f,lm)||!native_owned()||!quiet())return EIO;
 compact_fd=fd;state=2;return record(fd,"allocator_ready",1)?0:EIO;
}
int vn_config(void){if(!own_thread()||state!=2||!native_owned()||!quiet())return EIO;__atomic_store_n(&io_enabled,1,__ATOMIC_RELEASE);state=3;return 0;}
int vn_link(void){if(!own_thread()||state!=3||!native_owned())return EIO;int rc=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);if(!record(q.fd,"link_event_rc",rc)||rc)return EIO;state=4;return 0;}
static int guard(void *ctx,uint64_t owner){(void)ctx;return own_thread()&&state==5&&owner==route_owner&&!vl_stopped()&&native_owned()&&scope&&scope(scope_ctx,owner)&&!vl_stopped()&&native_owned();}
static int pull(void *ctx,uint8_t *p,size_t cap,size_t *n){(void)ctx;*n=0;if(cap<TF_MAX||!guard(NULL,route_owner))return EIO;unsigned z=0;int r=dequeue_local(&q,deq,p,&z);if(r<0)return EIO;if(!r){last_native_empty=1;return EAGAIN;}last_native_empty=0;*n=z;return 0;}
static int inject(void *ctx,const uint8_t *p,size_t n){(void)ctx;if(!guard(NULL,route_owner)||!tf_capacity(n))return EIO;
 int rc=vw_rx_prepare();if(!record(q.fd,"rx_prepare_rc",rc)||rc||vl_stopped()||!native_owned())return EIO;
 return inject_local(&q,rx,ev,p,(unsigned)n)?0:EIO;}
static int offer(void *ctx,const uint8_t *p,size_t n){(void)ctx;return guard(NULL,route_owner)?vl_offer(p,n):EIO;}
static int take(void *ctx,unsigned i,uint8_t *p,size_t cap,size_t *n){(void)ctx;*n=0;if(i!=0||!guard(NULL,route_owner))return EIO;return vn_take_ip(peers[i],p,cap,n);}
int vn_start_dynamic(uint64_t owner,uint32_t local,uint32_t peer,VNScope check,void *ctx){if((local&0xffc00000u)!=0x64400000u||(peer&0xffc00000u)!=0x64400000u||local==peer)return EINVAL;if(!own_thread()||state!=4||!owner||!check||vl_stopped()||!native_owned())return EIO;own_ip=local;peers[0]=peer;route_owner=owner;scope=check;scope_ctx=ctx;state=5;MEIO io={NULL,guard,pull,inject,offer,take};int rc=me_start_count(&edge,&io,owner,own_ip,lm,peers,pm,1,time64());if(rc){(void)vn_stop();return rc;}return 0;}
int vn_step(void){last_native_empty=0;if(!own_thread()||state!=5)return EIO;if(!guard(NULL,route_owner)){(void)vn_stop();return EIO;}int rc=vl_step();if(rc==EBUSY||rc==EAGAIN)return rc;if(!rc)rc=me_step(&edge,time64());if(rc){(void)vn_stop();return rc;}return 0;}
int vn_stop(void){if(!own_thread()||!state)return EIO;state=6;__atomic_store_n(&io_enabled,0,__ATOMIC_RELEASE);if(compact_fd>=0&&!trace.sealed){record(compact_fd,"edge_high_a",edge.peer[0].high);
 record(q.fd,"edge_high_b",edge.peer[1].high);
 record(q.fd,"edge_wait_a",edge.peer[0].waits);
 record(q.fd,"edge_wait_b",edge.peer[1].waits);
 record(q.fd,"edge_paused",edge.paused);
 record(q.fd,"edge_stop_fault",edge.fault);
 record(q.fd,"edge_stop_reject",edge.reject_reason);}
 me_stop(&edge);scope=NULL;scope_ctx=NULL;int rc=vns_stop(&stop_proof,vl_stop,dynamic_core_clear);if(!rc&&!flush_trace())return EIO;return rc;}
/* Unarmed failure: disable callbacks but never authorize unload. */
void vn_quarantine(void){if(own_thread()){__atomic_store_n(&io_enabled,0,__ATOMIC_RELEASE);state=6;native_uncertain=1;}}
int vn_quiesced(void){return own_thread()&&state==6&&!native_uncertain&&vns_quiesced(&stop_proof)&&!edge.active&&!__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE);}

#include "drain.h"
extern int vl_snapshot(V41Snapshot *);
int vn_snapshot(V41Snapshot *s,int *idle){if(!s||!idle)return EINVAL;*idle=0;memset(s,0,sizeof *s);if(!guard(NULL,route_owner))return ESTALE;if(edge.fault||edge.rejected||edge.peer[0].dropped||edge.peer[1].dropped){
 record(q.fd,"edge_snapshot_fault",edge.fault);
 record(q.fd,"edge_reject_reason",edge.reject_reason);
 record(q.fd,"edge_reject_length",edge.reject_length);
 record(q.fd,"edge_reject_type",edge.reject_type);
 record(q.fd,"edge_rejected",edge.rejected);
 record(q.fd,"edge_drop_a",edge.peer[0].dropped);
 record(q.fd,"edge_drop_b",edge.peer[1].dropped);
 return EIO;}
 *idle=last_native_empty&&me_idle(&edge);int rc=vl_snapshot(s);if(rc)return rc;
 for(unsigned i=0;i<2;i++){s->offered[i]=edge.peer[i].offered;s->injected[i]=edge.peer[i].injected+edge.peer[i].arp;}
 return guard(NULL,route_owner)?0:ESTALE;
}

/* A previously empty native TX queue is not a fresh observation. After
 * the launcher has frozen, check it once more on the sole native worker.
 * Late work is a failed diagnostic, never silently counted as success.
 * dequeue_local retains its existing ownership and quarantine checks.
 * No claim that the queue cannot refill after the final observation. */
int vn_late_empty(void){
 static uint8_t late[TF_MAX];
 if(!guard(NULL,route_owner))return ESTALE;
 unsigned n=0;int rc=dequeue_local(&q,deq,late,&n);
 for(unsigned i=0;i<sizeof late;i++)((volatile uint8_t*)late)[i]=0;
 if(!record(q.fd,"late_dequeue_rc",rc)||!record(q.fd,"late_dequeue_bytes",n))return EIO;
 if(rc||n)return EIO;
 last_native_empty=1;
 return guard(NULL,route_owner)?0:ESTALE;
}
