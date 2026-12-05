/* Included in attach.c: all native calls on the worker, never from callbacks. */
#include "multi-wire.h"
#include <errno.h>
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
static int inject_local(QueryContext *q,uint32_t rx,uint32_t ev,const uint8_t *frame,unsigned len){
 if(!test_size(len)||!owned(q->cont,q->a,q->f,q->mac)||desc[D_RX]!=rx||desc[D_EVENT]!=ev)return 0;
 SceUID fd=q->fd;void *p=((packet_alloc_fn)(uintptr_t)q->a)(desc,len,4);if(!p)return 0;
 PmObservation o={0},now={0};Hold h[3]={{0}};int ok=0,unsafe=0,wrote=0;
 if(!io_meta(q,p,len,&o)||o.length||o.segment_span||o.data>UINT32_MAX-len)goto done;
 if(!hold_span(fd,&h[0],(uintptr_t)p,0x24,&unsafe)||!hold_span(fd,&h[1],o.segment,0x10,&unsafe)||!hold_span(fd,&h[2],o.data,len,&unsafe))goto done;
 if(!io_meta(q,p,len,&now)||!obs_same(&o,&now)||!owned(q->cont,q->a,q->f,q->mac)||desc[D_RX]!=rx||desc[D_EVENT]!=ev||!record(fd,"finalize_attempt",len))goto done;
 wrote=1;for(unsigned i=0;i<len;i++)((volatile uint8_t *)o.data)[i]=frame[i];
 *(volatile uint32_t *)(o.segment+0xc)=(uint32_t)o.data+len;
 *(volatile uint32_t *)((uintptr_t)p+8)=len;
 if(!io_meta(q,p,len,&now)||now.data!=o.data||now.segment!=o.segment||now.length!=len||now.segment_span!=len){unsafe=1;goto done;}
 for(unsigned i=0;i<len;i++)if(((volatile const uint8_t *)o.data)[i]!=frame[i]){unsafe=1;goto done;}
 ok=record(fd,"finalize_verified",1);
done:
 if(!release_holds(fd,h,3))unsafe=1;
 if(unsafe||(!ok&&wrote)||!owned(q->cont,q->a,q->f,q->mac)){record(fd,"io_quarantined",1);return 0;}
 if(!ok||!owned(q->cont,q->a,q->f,q->mac)||desc[D_RX]!=rx||desc[D_EVENT]!=ev||!record(fd,"publish_attempt",1)){
  if(wrote){record(fd,"io_quarantined",1);return 0;}
  ((packet_free_fn)(uintptr_t)q->f)(desc,p);return 0;
 }
 /* Reference ABI transfers ownership on RX call. Never free or access p after it. */
 int rc=((rx_fn)(uintptr_t)rx)(desc,p);int logged=record(fd,"publish_rc",rc);if(rc!=0||!logged)return 0;
 rc=((event_fn)(uintptr_t)ev)(desc,0,0,4,NULL,0);return record(fd,"rx_ready_rc",rc)&&rc==0;
}
static int dequeue_local(QueryContext *q,uint32_t deq,uint8_t *frame,unsigned *n){
 *n=0;if(!owned(q->cont,q->a,q->f,q->mac)||desc[D_DEQ]!=deq)return -1;
 void *p=((deq_fn)(uintptr_t)deq)(desc);if(!p)return 0;
 PmObservation o={0},now={0};Hold h={0};int ok=0,unsafe=0;
 if(io_meta(q,p,0,&o)&&hold_span(q->fd,&h,o.data,o.length,&unsafe)&&io_meta(q,p,0,&now)&&obs_same(&o,&now)){
  for(unsigned i=0;i<o.length;i++)frame[i]=((volatile const uint8_t *)o.data)[i];
  *n=o.length;ok=1;
 }
 if(!release_holds(q->fd,&h,1))unsafe=1;
 if(unsafe||!owned(q->cont,q->a,q->f,q->mac)){record(q->fd,"io_quarantined",1);return -1;}
 ((packet_free_fn)(uintptr_t)q->f)(desc,p);record(q->fd,"tx_free_returned",1);return ok?1:-1;
}
static int marker_present(const char *path,const char *value){unsigned len=strlen(value);char b[32];if(len>=sizeof b)return 0;SceUID f=ksceIoOpen(path,SCE_O_RDONLY,0);if(f<0)return 0;int n=ksceIoRead(f,b,sizeof b);ksceIoClose(f);return n==(int)len&&!memcmp(b,value,len);}
static int wait_marker(const char *path,const char *value){unsigned ms=!strcmp(path,RUN_GATE)?90000:!strcmp(path,CLEAN_GATE)?25000:10000;uint32_t begin=now_ms();while(!elapsed(begin,now_ms(),ms)){if(strcmp(path,CLEAN_GATE)&&(marker_present(STOP_GATE,STOP_VALUE)||marker_present(CLEAN_GATE,CLEAN_VALUE)))return 0;if(marker_present(path,value))return 1;ksceKernelDelayThread(100000);}return 0;}
static int stopped(void){return marker_present(STOP_GATE,STOP_VALUE)||marker_present(CLEAN_GATE,CLEAN_VALUE);}
static uint32_t data_begin;
static int data_expired(void){return elapsed(data_begin,now_ms(),DATA_BUDGET_MS);}
static int kernel_take(SceUID fd,size_t *n){
 uint32_t begin=now_ms();
 while(!elapsed(begin,now_ms(),STEP_BUDGET_MS)&&!data_expired()){
  if(stopped())return 0;
  int rc=mb_receive(&kernel_box,LAN_DIR,lan_in,sizeof lan_in,n);if(rc==MB_OK)return record(fd,"kernel_take_step",kernel_box.next-1)&&stamp(fd,"kernel_take_ms");
  if(rc!=MB_PENDING){record(fd,"mail_receive_error",rc);return 0;}
  ksceKernelDelayThread(50000);
 }
 record(fd,"mail_timeout_step",kernel_box.next);return 0;
}
static int kernel_publish(SceUID fd,size_t n){if(data_expired()||stopped())return 0;int rc=mb_publish(&kernel_box,LAN_DIR,lan_out,n);return record(fd,"mail_publish_rc",rc)&&record(fd,"kernel_publish_step",kernel_box.next?kernel_box.next-1:0)&&stamp(fd,"kernel_publish_ms")&&rc==MB_OK;}
static uint8_t expected_rx[FRAME_MAX];
typedef struct {QueryContext *q;uint32_t rx,deq,ev;unsigned seq,arp,tx,received;} WgNative;
static int wg_native_pull(void *ctx,uint8_t *p,size_t cap,size_t *n){
 WgNative *c=ctx;*n=0;if(cap<FRAME_MAX)return EINVAL;
 unsigned got=0;int r=dequeue_local(c->q,c->deq,p,&got);if(r<0)return EIO;if(!r)return EAGAIN;
 if(arp_request(p,got)&&c->arp<4){++c->arp;record(c->q->fd,"arp_request_seen",c->arp);}
 else if(round_out(p,got,c->seq)&&!c->tx)c->tx=1;
 else return EIO;
 *n=got;return 0;
}
static int wg_native_inject(void *ctx,const uint8_t *p,size_t n){
 WgNative *c=ctx;
 if(!test_size(n)||n>FRAME_MAX)return EINVAL;
 if(n==64&&be16(p+12)==0x0806){arp_reply(expected_rx);if(memcmp(p,expected_rx,64))return EIO;}
 else{if(c->received||n!=round_size(c->seq)||!round_frame(expected_rx,n,c->seq)||memcmp(p,expected_rx,n))return EIO;c->received++;}
 return inject_local(c->q,c->rx,c->ev,p,(unsigned)n)?0:EIO;
}
static void network_probe(uint32_t nid,uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){
 SceUID fd=ksceIoOpen(IO_REPORT,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_EXCL,0666);if(fd<0)return;
 compact_fd=fd;record(fd,"compact_checks",1);
 uint32_t rx=desc[D_RX],deq=desc[D_DEQ],ev=desc[D_EVENT];int success=0;
 if(!source_ok(fd,"rx_module_match",rx,nid)||!source_ok(fd,"deq_module_match",deq,nid)||!source_ok(fd,"event_module_match",ev,nid)||!rx||!deq||!ev||rx==deq||rx==ev||deq==ev||!owned(cont,a,f,mac))goto done;
 if(!wait_marker(CONFIG_GATE,CONFIG_VALUE))goto done;
 __atomic_store_n(&io_enabled,1,__ATOMIC_RELEASE);if(!record(fd,"config_ready",1)||!wait_marker(LINK_GATE,LINK_VALUE))goto done;
 if(!owned(cont,a,f,mac)||desc[D_EVENT]!=ev)goto done;
 int rc=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);if(!record(fd,"link_event_rc",rc)||rc!=0||!record(fd,"link_ready",1)||!wait_marker(RUN_GATE,RUN_VALUE))goto done;
 QueryContext q={fd,64,cont,a,f,mac,0};
 WgNative native={&q,rx,deq,ev,0,0,0,0};
 const struct wg_diag_ops ops={wg_native_pull,wg_native_inject,&native};
 data_begin=now_ms();record(fd,"data_begin_ms",data_begin);
 size_t n=0,z=0;
 if(!kernel_take(fd,&n)||n!=32||memcmp(lan_in,kernel_provision.peer_key,32)||!wg_handshake_start(lan_out,sizeof lan_out,&z)||!kernel_publish(fd,z)||!kernel_take(fd,&n)||!wg_handshake_finish(lan_in,n,lan_out,sizeof lan_out,&z)||!kernel_publish(fd,z)||!record(fd,"crypto_handshake_pass",1))goto done;
 /* Index 4 has independent route confirmation by the launcher before RUN_GATE. */
 if(!wg_start(&ops,4)||!record(fd,"wg_edge_ready",1))goto done;
 unsigned completed=0;
 for(unsigned seq=0;seq<ROUND_COUNT;seq++){
  unsigned len=round_size(seq);int match=0;
  native.seq=seq;native.tx=0;native.received=0;
  if(stopped()||data_expired()||!record(fd,"round",seq+1)||!record(fd,"round_frame_bytes",len)||!kernel_take(fd,&n)||!stamp(fd,"ingress_begin_ms")||!wg_ingress(lan_in,n)||native.received!=1||!record(fd,"encrypted_rx_verified",seq+1)||!stamp(fd,"ingress_done_ms"))break;
  if(seq==0){int rejected=wg_replay_rejected(lan_in,n)&&native.received==1;if(!record(fd,"wg_replay_rejected",rejected)||!rejected)break;}
  uint32_t tx_begin=now_ms();record(fd,"native_tx_begin_ms",tx_begin);
  while(!elapsed(tx_begin,now_ms(),INNER_BUDGET_MS)&&!data_expired()){
   if(marker_present(STOP_GATE,STOP_VALUE)||marker_present(CLEAN_GATE,CLEAN_VALUE))break;
   int r=wg_poll(lan_out,sizeof lan_out,&z);if(r<0){record(fd,"wg_poll_error",r);break;}if(r>0){match=native.tx&&stamp(fd,"native_tx_encrypted_ms")&&kernel_publish(fd,z);break;}
   ksceKernelDelayThread(50000);
  }
  if(!match||!record(fd,"round_tx_match",seq+1))break;
  completed++;
 }
 success=completed==ROUND_COUNT&&kernel_box.next==MB_STEPS;
 record(fd,"rounds_completed",completed);record(fd,"tx_test_match",success);
done:record(fd,"wg_last_stage",wg_stage());wg_stop();record(fd,"wg_teardown_returned",1);record(fd,"io_test_pass",success);stamp(fd,"io_result_ms");record(fd,"io_result_ready",1);
 if(__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE))record(fd,"cleanup_gate",wait_marker(CLEAN_GATE,CLEAN_VALUE));
 __atomic_store_n(&io_enabled,0,__ATOMIC_RELEASE);record(fd,"io_complete",1);compact_fd=-1;ksceIoClose(fd);
}
