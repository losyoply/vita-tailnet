/* Included in attach.c: all native calls on the worker, never from callbacks. */
#include "multi-wire.h"
#include "../../4b300/capacity.h"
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
 unsigned capacity=tf_capacity(len);if(!capacity||!owned(q->cont,q->a,q->f,q->mac)||desc[D_RX]!=rx||desc[D_EVENT]!=ev)return 0;
 SceUID fd=q->fd;void *p=((packet_alloc_fn)(uintptr_t)q->a)(desc,capacity,4);if(!p)return 0;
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
static int wait_marker(const char *path,const char *value){for(unsigned i=0;i<100;i++){if(strcmp(path,CLEAN_GATE)&&(marker_present(STOP_GATE,STOP_VALUE)||marker_present(CLEAN_GATE,CLEAN_VALUE)))return 0;if(marker_present(path,value))return 1;ksceKernelDelayThread(100000);}return 0;}
#include "pilot70-kernel.h"
static uint8_t tx_frame_buf[FRAME_MAX],rx_frame_buf[FRAME_MAX];
static void network_probe(uint32_t nid,uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){
 SceUID fd=ksceIoOpen(IO_REPORT,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_EXCL,0666);if(fd<0)return;
 uint32_t rx=desc[D_RX],deq=desc[D_DEQ],ev=desc[D_EVENT];int success=0;
 if(!source_ok(fd,"rx_module_match",rx,nid)||!source_ok(fd,"deq_module_match",deq,nid)||!source_ok(fd,"event_module_match",ev,nid)||!rx||!deq||!ev||rx==deq||rx==ev||deq==ev||!owned(cont,a,f,mac))goto done;
 if(!wait_marker(CONFIG_GATE,CONFIG_VALUE))goto done;
 __atomic_store_n(&io_enabled,1,__ATOMIC_RELEASE);if(!record(fd,"config_ready",1)||!wait_marker(LINK_GATE,LINK_VALUE))goto done;
 if(!owned(cont,a,f,mac)||desc[D_EVENT]!=ev)goto done;
 int rc=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);if(!record(fd,"link_event_rc",rc)||rc!=0||!record(fd,"link_ready",1)||!wait_marker(RUN_GATE,RUN_VALUE))goto done;
 QueryContext q={fd,64,cont,a,f,mac,0};
 unsigned completed=0,arp=0,dropped=0;
 for(unsigned seq=0;seq<ROUND_COUNT;seq++){
  if(seq==6||seq==12){
   int second=seq==12;
   if(!pilot69_worker(&q,rx,ev,deq,seq/6))break;
   if(!record(fd,second?"before_twelve_parked":"before_six_parked",1))break;
   int parked_ok=0;for(unsigned tick=0;tick<1800;tick++){
    if(marker_present(STOP_GATE,STOP_VALUE)||np_kernel_event()!=np_epoch)break;
    if(marker_present(second?PARK_GATE2:PARK_GATE,PARK_VALUE)){parked_ok=1;break;}
    ksceKernelDelayThread(100000);
   }
   if(!parked_ok)break;
   uint32_t prior=np_epoch;
   uint32_t wake=0;for(unsigned tick=0;tick<6000;tick++){
    if(marker_present(STOP_GATE,STOP_VALUE))break;
    uint32_t e=np_kernel_event();if(np_real_wake(prior,e)){wake=e;break;}
    ksceKernelDelayThread(100000);
   }
   if(!wake||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||desc[D_RX]!=rx||desc[D_DEQ]!=deq)break;
   if(!record(fd,second?"wake_event2":"wake_event",wake)||!record(fd,second?"retained_descriptor2":"retained_descriptor",1))break;
   int armed=0;for(unsigned tick=0;tick<6000&&np_kernel_event()==wake;tick++){
    if(marker_present(STOP_GATE,STOP_VALUE))break;
    if(marker_present(second?REARM_GATE2:REARM_GATE,REARM_VALUE)){armed=1;break;}
    ksceKernelDelayThread(100000);
   }
   if(!armed||np_kernel_event()!=wake||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev)break;
   stop_baseline=__atomic_load_n(&events[1],__ATOMIC_ACQUIRE);
   np_kernel_set_epoch(wake);
   if(!owned(cont,a,f,mac))break;
   int link=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);
   if(!record(fd,"wake_link_rc",link)||link||!record(fd,second?"wake_link_ready2":"wake_link_ready",1)||!wait_marker(second?RESUME_GATE2:RESUME_GATE,RESUME_VALUE)||!np_kernel_io())break;
  }
  unsigned len=round_size(seq);int match=0;
  if(!record(fd,"round_enter",seq+1))break;
  if(marker_present(STOP_GATE,STOP_VALUE)||marker_present(CLEAN_GATE,CLEAN_VALUE)){record(fd,"round_exit_stop",seq+1);break;}
  if(!owned(cont,a,f,mac)){record(fd,"round_exit_owner",seq+1);record(fd,"round_event",np_kernel_event());record(fd,"round_stop_count",__atomic_load_n(&events[1],__ATOMIC_ACQUIRE));break;}
  if(!record(fd,"round_enter_owned",seq+1))break;
  if(marker_present(STOP_GATE,STOP_VALUE)||marker_present(CLEAN_GATE,CLEAN_VALUE)||!record(fd,"round",seq+1)||!record(fd,"round_frame_bytes",len)||!round_frame(rx_frame_buf,len,seq)||!inject_local(&q,rx,ev,rx_frame_buf,len)||!record(fd,"udp_in_published",seq+1))break;
  for(unsigned tick=0;tick<800;tick++){
   if(marker_present(STOP_GATE,STOP_VALUE)||marker_present(CLEAN_GATE,CLEAN_VALUE))break;
   unsigned n=0;int r=dequeue_local(&q,deq,tx_frame_buf,&n);if(r<0)break;
   if(r>0){if(arp_request(tx_frame_buf,n)&&arp<8){arp++;record(fd,"arp_request_seen",arp);arp_reply(rx_frame_buf);if(!inject_local(&q,rx,ev,rx_frame_buf,64))break;}
    else if(round_out(tx_frame_buf,n,seq)){match=1;break;}
    else if(++dropped>=8)break;
   }else ksceKernelDelayThread(50000);
  }
  if(!match){record(fd,"round_tx_timeout_or_error",seq+1);break;}
  if(!record(fd,"round_tx_match",seq+1))break;
  completed++;
 }
 success=completed==ROUND_COUNT;
 if(success){
  unsigned session=1;
  for(;;){
   success=pilot69_worker(&q,rx,ev,deq,session);
   uint32_t prior=np_epoch,wake=0;char rearm[96],resume[96];
   unsigned retiring=p70_session;
   if(!p81_retired||p81_unsafe||!retiring||retiring==UINT32_MAX||!record(fd,"active_native_retired",retiring))break;
   uint32_t last=prior;
   for(;;){
   wake=0;__atomic_store_n(&p90_wake_stage,0,__ATOMIC_RELEASE);
   while(!marker_present(STOP_GATE,STOP_VALUE)){uint32_t e=np_kernel_event();if(m91_new_candidate(prior,last,e)){wake=e;break;}ksceKernelDelayThread(100000);}
   last=wake;
   if(!wake||!w82_gate(rearm,REARM_GATE,wake)||!w82_gate(resume,RESUME_GATE,wake)||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||desc[D_RX]!=rx||desc[D_DEQ]!=deq)goto done;
   p90_previous=prior;p90_target=wake;__atomic_store_n(&p90_wake_stage,1,__ATOMIC_RELEASE);
   record(fd,"active_wake",wake);record(fd,"retained_descriptor",retiring);
   while(np_kernel_event()==wake&&!marker_present(STOP_GATE,STOP_VALUE)&&!marker_present(rearm,REARM_VALUE))ksceKernelDelayThread(100000);
   if(np_kernel_event()!=wake&&!p81_unsafe)continue;
   if(!marker_present(rearm,REARM_VALUE)||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||p81_unsafe)goto done;
   stop_baseline=__atomic_load_n(&events[1],__ATOMIC_ACQUIRE);np_kernel_set_epoch(wake);
   if(!owned(cont,a,f,mac)){if(np_kernel_event()!=wake&&!p81_unsafe)continue;goto done;}
   int link=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);
   if(!record(fd,"wake_link_rc",link)||link)goto done;
   __atomic_store_n(&p90_wake_stage,2,__ATOMIC_RELEASE);record(fd,"wake_link_ready",retiring);
   while(np_kernel_event()==wake&&!marker_present(STOP_GATE,STOP_VALUE)&&!marker_present(resume,RESUME_VALUE))ksceKernelDelayThread(100000);
   if(np_kernel_event()!=wake&&!p81_unsafe)continue;
   if(!marker_present(resume,RESUME_VALUE)||!np_kernel_io()||p81_unsafe)goto done;
   session=retiring+1;break;
   }
  }
 }
 record(fd,"rounds_completed",completed);record(fd,"tx_test_match",success);record(fd,"unmatched_frames",dropped);
done:record(fd,"io_test_pass",success);record(fd,"io_result_ready",1);
 if(__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)&&np_kernel_io())record(fd,"cleanup_gate",wait_marker(CLEAN_GATE,CLEAN_VALUE));
 __atomic_store_n(&io_enabled,0,__ATOMIC_RELEASE);record(fd,"io_complete",1);ksceIoClose(fd);
}
