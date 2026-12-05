/* Diagnostic only. Permission-gated synthetic payload roundtrip, never submit packets.
 * Never set address, IFF_UP, MTU or routes.
 * Descriptor and callbacks remain valid until a normal user-controlled reboot. */
#include <psp2kern/kernel/modulemgr.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/sysmem.h>
#include <psp2kern/io/fcntl.h>
#include <taihen.h>
#include "../kernel_lifecycle_bg66.h"
#include <string.h>
#include "attach-contract.h"
#include "alloc-contract.h"
#include "mem-query.h"
#include "packet-meta.h"
#include "payload-check.h"
#include "local-wire.h"
extern int module_get_export_func(SceUID,const char *,uint32_t,uint32_t,uintptr_t *);
static uint32_t desc[D_WORDS] __attribute__((aligned(16)));
static volatile unsigned events[4];
static SceUID worker=-1;
static unsigned io_enabled,p81_unsafe;
#include "../../4b31b/trace.h"
static Trace p77_trace;
static SceUID p77_compact_fd=-1;
static int disk_record(SceUID fd,const char *k,uint32_t v){char b[64];unsigned n=field(b,k,v);return ksceIoWrite(fd,b,n)==(int)n;}
static int record(SceUID fd,const char *k,uint32_t v){if(v&&!strcmp(k,"io_quarantined"))p81_unsafe=1;return fd==p77_compact_fd?trace_add(&p77_trace,k,v):disk_record(fd,k,v);}
static int p77_trace_write(void *v,const char *k,uint32_t n){return disk_record(*(SceUID*)v,k,n);}

static int init(void *d,int arg){(void)arg;__atomic_add_fetch(&events[0],1,__ATOMIC_RELAXED);return d==desc&&__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)?0:(int)0x80010010u;}
static int stop(void *d,int arg){(void)d;(void)arg;__atomic_add_fetch(&events[1],1,__ATOMIC_RELAXED);return 0;}
static int kick(void *d,int arg){(void)arg;__atomic_add_fetch(&events[2],1,__ATOMIC_RELAXED);return d==desc&&__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)?0:(int)0x80010010u;}
static int mcast(void *d,const void *p,int n){(void)d;(void)p;(void)n;return 0;}
static int ioctl(void *d,uint32_t cmd,void *p,int n){(void)cmd;(void)p;(void)n;__atomic_add_fetch(&events[3],1,__ATOMIC_RELAXED);return d==desc&&__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)?0:(int)0x80010016u;}
static int gate_ready(void){char b[sizeof GATE_VALUE];SceUID fd=ksceIoOpen(GATE,SCE_O_RDONLY,0);if(fd<0)return 0;int n=ksceIoRead(fd,b,sizeof b);ksceIoClose(fd);return n==(int)sizeof GATE_VALUE-1&&!memcmp(b,GATE_VALUE,sizeof GATE_VALUE-1);}
static int alloc_gate_ready(void){char b[sizeof ALLOC_VALUE];SceUID fd=ksceIoOpen(ALLOC_GATE,SCE_O_RDONLY,0);if(fd<0)return 0;int n=ksceIoRead(fd,b,sizeof b);ksceIoClose(fd);return n==(int)sizeof ALLOC_VALUE-1&&!memcmp(b,ALLOC_VALUE,sizeof ALLOC_VALUE-1);}
static int source_ok(SceUID fd,const char *key,uint32_t fn,uint32_t nid){uint32_t found=0;SceKernelModuleName name={0};int rc=-1;if(fn&~1u)rc=ksceKernelGetModuleInfoMinByAddr(KERNEL_PID,(const void *)(uintptr_t)(fn&~1u),&found,NULL,&name);int ok=rc>=0&&found==nid&&!memcmp(name.s,"SceNetPs",9);return record(fd,key,ok)&&ok;}
static int quiet(void){for(unsigned i=0;i<4;i++)if(__atomic_load_n(&events[i],__ATOMIC_RELAXED))return 0;return 1;}
static int descriptor_owned(uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){return cont&&desc[0x0d]==cont&&desc[D_ALLOC]==a&&desc[D_FREE]==f&&a!=f&&(a&~1u)!=(f&~1u)&&desc[D_TYPE]==5&&desc[D_MAX_MTU]==1280&&!memcmp(&desc[D_MAC],mac,6);}
static unsigned stop_baseline;
static int owned(uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){return np_kernel_io()&&descriptor_owned(cont,a,f,mac)&&(quiet()||(__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)&&__atomic_load_n(&events[1],__ATOMIC_RELAXED)==stop_baseline));}
typedef struct {SceUID fd;uint32_t requested,cont,a,f;const uint8_t *mac;unsigned map_count;} QueryContext;
/* Restrict to a live allocator-owned object. Do not interpret VA translation as an allocation bound. */
static int mapped(void *ctx,uintptr_t addr,uint32_t len){QueryContext *q=ctx;unsigned step=++q->map_count;int reason=0;uintptr_t pa=0;void *base=NULL;SceSize size=0;
 if(!span_ok(addr,len)||!owned(q->cont,q->a,q->f,q->mac))reason=1;
 else {SceUID a=ksceKernelFindMemBlockByAddr((const void *)addr,0),b=ksceKernelFindProcMemBlockByAddr(KERNEL_PID,(const void *)addr,0);if(a<0||a!=b)reason=2;
  else if(ksceKernelGetMemBlockBase(a,&base)<0||ksceKernelGetMemBlockAllocMapSize(a,&size)<0||!within_block(addr,len,(uintptr_t)base,size))reason=3;
  else if(ksceKernelFindMemBlockByAddr((const void *)(addr+len-1),0)!=a||ksceKernelFindProcMemBlockByAddr(KERNEL_PID,(const void *)(addr+len-1),0)!=a)reason=4;
  else if(ksceKernelVAtoPA((const void *)addr,&pa)<0||ksceKernelVAtoPA((const void *)(addr+len-1),&pa)<0)reason=5;
 }
 return record(q->fd,"map_step",step)&&record(q->fd,"map_reason",reason)&&!reason;
}
static int read_word(void *ctx,uintptr_t addr,uint32_t *v){QueryContext *q=ctx;if(!owned(q->cont,q->a,q->f,q->mac)||!record(q->fd,"metadata_read_attempt",1)||!mapped(ctx,addr,4))return 0;*v=*(volatile const uint32_t *)addr;return record(q->fd,"metadata_read_returned",1);}
static int inspect(QueryContext *q,void *pkt,PayloadSpan *s){PmObservation o;int rc=packet_meta((uintptr_t)pkt,q->requested,mapped,read_word,q,&o);int ok=record(q->fd,"meta_status",rc)&&record(q->fd,"metadata_read_count",o.read_count);if(rc!=PM_OK)return 0;ok=record(q->fd,"packet_length",o.length)&&record(q->fd,"segment_span",o.segment_span)&&ok;if(!ok||o.length||o.segment_span)return 0;*s=(PayloadSpan){(uintptr_t)pkt,o.segment,o.data,q->requested};return 1;}
/* Type recognition and reference retention are distinct from heap object capacity. */
static int block_proof(SceUID fd,uintptr_t addr,uint32_t n,BlockProof *out){
 if(!span_ok(addr,n))return 0;
 SceUID uid=ksceKernelFindMemBlockByAddr((void *)addr,0);void *base=NULL;SceSize size=0;unsigned type=0;
 if(uid<0||ksceKernelFindProcMemBlockByAddr(KERNEL_PID,(void *)addr,0)!=uid||ksceKernelFindMemBlockByAddr((void *)(addr+n-1),0)!=uid||ksceKernelFindProcMemBlockByAddr(KERNEL_PID,(void *)(addr+n-1),0)!=uid)return 0;
 int br=ksceKernelGetMemBlockBase(uid,&base),sr=ksceKernelGetMemBlockAllocMapSize(uid,&size),tr=ksceKernelGetMemBlockType(uid,&type);
 *out=(BlockProof){uid,(uintptr_t)base,size,type};
 int ok=br==0&&sr==0&&tr==0&&proof_rw(out,addr,n);
 return record(fd,"block_type_rc",tr)&&record(fd,"block_type",type)&&record(fd,"block_rw_proof",ok)&&ok;
}
static int permission_control(SceUID fd){SceUID uid=ksceKernelAllocMemBlock("vt_payload27",SCE_KERNEL_MEMBLOCK_TYPE_KERNEL_RW,4096,NULL);if(!record(fd,"control_alloc_rc",uid<0?(uint32_t)uid:0)||uid<0){if(uid>=0)ksceKernelFreeMemBlock(uid);return 0;}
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
static int alloc_probe(uint32_t nid,uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){
 int pass=0;SceUID fd=ksceIoOpen(ALLOC_REPORT,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_EXCL,0666);if(fd<0)return 0;
 int armed=0;for(unsigned i=0;i<150;i++){if(alloc_gate_ready()){armed=1;break;}ksceKernelDelayThread(100000);}
 if(!record(fd,"alloc_gate",armed)||!armed)goto done;
 int am=source_ok(fd,"alloc_module_match",a,nid),fm=source_ok(fd,"free_module_match",f,nid);
 int own=owned(cont,a,f,mac);
 if(!record(fd,"descriptor_gate",own)||!am||!fm||!own)goto done;
 int control=permission_control(fd);if(!record(fd,"control_completed",control)||!control)goto done;
 unsigned completed=payload_pair(fd,cont,a,f,mac)?2:0;
 record(fd,"total_completed",completed);record(fd,"roundtrip_result",completed==2);
 pass=completed==2&&owned(cont,a,f,mac)&&quiet();
 record(fd,"descriptor_unchanged",owned(cont,a,f,mac));record(fd,"callbacks_quiet",quiet());
done:record(fd,"alloc_complete",1);ksceIoClose(fd);return pass;
}
#include "native-local.h"
static int run(SceSize argc,void *args){
 (void)argc;(void)args;
 SceUID fd=ksceIoOpen(REPORT,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_EXCL,0666);if(fd<0)return 0;
 if(!record(fd,"worker_started",1))goto done;
 int armed=0;for(unsigned i=0;i<50;i++){if(gate_ready()){armed=1;break;}ksceKernelDelayThread(100000);}
 if(!record(fd,"launcher_gate",armed)||!armed)goto done;
 SceKernelFwInfo fw={0};fw.size=sizeof fw;int fr=ksceKernelGetSystemSwVersion(&fw);
 uintptr_t entry=0;uint32_t nid=0;SceKernelModuleName name={0};int er=module_get_export_func(KERNEL_PID,"SceNetPs",0xB2A5C920u,0x1ABF937Du,&entry),mr=-1;
 if(er>=0&&entry&&(entry&~(uintptr_t)1))mr=ksceKernelGetModuleInfoMinByAddr(KERNEL_PID,(const void *)(entry&~(uintptr_t)1),&nid,NULL,&name);
 int match=mr>=0&&!memcmp(name.s,"SceNetPs",9);
 int ok=fr>=0&&eligible(fw.version,nid,match,er>=0&&entry!=0);
 if(!record(fd,"firmware",fw.version)||!record(fd,"module_nid",nid)||!record(fd,"resolve_result",er)||!record(fd,"module_info_result",mr)||!record(fd,"identity_gate",ok)||!ok)goto done;
 /* Distinct local unicast MAC, not the reference project's MAC. */
 const uint8_t mac[6]={0x02,0x56,0x54,0x91,0x01,0x01};
 desc[D_INIT]=(uintptr_t)init;desc[D_STOP]=(uintptr_t)stop;desc[D_KICK]=(uintptr_t)kick;desc[D_MCAST]=(uintptr_t)mcast;desc[D_IOCTL]=(uintptr_t)ioctl;
 desc[D_TYPE]=5;memcpy(&desc[D_MAC],mac,sizeof mac);desc[D_MAX_MTU]=1280;desc[D_SOFTC]=(uintptr_t)events;
 if(!record(fd,"attach_attempt",1))goto done;
 /* No module lock held. Attach descriptor is ours. Packet metadata gated separately. */
 int rc=((int (*)(void *))entry)(desc);
 record(fd,"attach_result",rc);
 unsigned mask=0;const unsigned slots[]={D_ALLOC,D_FREE,D_RX,D_DEQ,D_EVENT,D_MTU,0x0d};for(unsigned i=0;i<7;i++)if(desc[slots[i]])mask|=1u<<i;
 record(fd,"services_present_mask",mask);
 /* Attach defaults to 1500; D_MAX_MTU sets the ceiling only. Set actual
  * MTU via the owned descriptor service, before admin/alias/link changes.
  * No wlan0 ioctl, no pointer arithmetic on ifnet, no guessed setter. */
 if(rc||mask!=0x7f||!quiet()||!np_kernel_io()||!descriptor_owned(desc[0x0d],desc[D_ALLOC],desc[D_FREE],mac)||!source_ok(fd,"mtu_module_match",desc[D_MTU],nid))goto done;
 uint32_t mtu_fn=desc[D_MTU],cont0=desc[0x0d],a0=desc[D_ALLOC],f0=desc[D_FREE];
 if(!np_kernel_io()||!descriptor_owned(cont0,a0,f0,mac)||desc[D_MTU]!=mtu_fn||!record(fd,"mtu_set_attempt",1280))goto done;
 int mt=((int (*)(void *,uint32_t))(uintptr_t)mtu_fn)(desc,1280);
 if(!record(fd,"mtu_set_rc",mt)||mt||!np_kernel_io()||!descriptor_owned(cont0,a0,f0,mac)||desc[D_MTU]!=mtu_fn||!quiet())goto done;

 for(unsigned i=0;i<4;i++){const char *labels[]={"init_count","stop_count","kick_count","ioctl_count"};record(fd,labels[i],__atomic_load_n(&events[i],__ATOMIC_RELAXED));}
 if(record(fd,"complete",1)&&rc==0&&mask==0x7f){uint32_t cont=desc[0x0d],a=desc[D_ALLOC],f=desc[D_FREE];ksceIoClose(fd);if(alloc_probe(nid,cont,a,f,mac))network_probe(nid,cont,a,f,mac);return 0;}
done:ksceIoClose(fd);return 0;
}
int module_start(SceSize argc,const void *args){(void)argc;(void)args;
 if(np_register()<0)return -1;
 /* A power callback is already registered: never unload its code on a
  * second registration failure. No worker or interface is created. */
 if(sl_register()<0)return SCE_KERNEL_START_SUCCESS;
 worker=ksceKernelCreateThread("vt_attach63",run,0x40,0x3000,0,0,NULL);
 if(worker>=0)ksceKernelStartThread(worker,0,NULL);
 /* Keep module resident even if worker setup failed, never unload in session. */
 return SCE_KERNEL_START_SUCCESS;
}
int module_stop(SceSize argc,const void *args){(void)argc;(void)args;return SCE_KERNEL_STOP_CANCEL;}
