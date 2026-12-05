
extern int vl_poll(void),vl_step(void),vl_stop(void),vl_stopped(void);
extern int vl_offer(const uint8_t *,size_t);
extern int vn_take_ip(uint32_t,uint8_t *,size_t,size_t *);
#include "stop-proof.h"
extern void cfg_close(void);
static ME edge;
static QueryContext q;
static uint32_t rx,deq,ev;
static SceUID thread=-1;
static unsigned state;
static VNStop stop_proof;
static uint64_t route_owner;
static VNScope scope;
static void *scope_ctx;
static const uint8_t lm[6]={2,0x56,0x54,0x30,1,1},pm[2][6]={{2,0x56,0x54,0x30,2,1},{2,0x56,0x54,0x30,3,1}};
static const uint32_t peers[2]={0xc612e602u,0xc612e603u};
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
static int pull(void *ctx,uint8_t *p,size_t cap,size_t *n){(void)ctx;*n=0;if(cap<TF_MAX||!guard(NULL,route_owner))return EIO;unsigned z=0;int r=dequeue_local(&q,deq,p,&z);if(r<0)return EIO;if(!r)return EAGAIN;*n=z;return 0;}
static int inject(void *ctx,const uint8_t *p,size_t n){(void)ctx;if(!guard(NULL,route_owner)||!tf_capacity(n))return EIO;return inject_local(&q,rx,ev,p,(unsigned)n)?0:EIO;}
static int offer(void *ctx,const uint8_t *p,size_t n){(void)ctx;return guard(NULL,route_owner)?vl_offer(p,n):EIO;}
static int take(void *ctx,unsigned i,uint8_t *p,size_t cap,size_t *n){(void)ctx;*n=0;if(i>=2||!guard(NULL,route_owner))return EIO;return vn_take_ip(peers[i],p,cap,n);}
int vn_start(uint64_t owner,VNScope check,void *ctx){if(!own_thread()||state!=4||!owner||!check||vl_stopped()||!native_owned())return EIO;route_owner=owner;scope=check;scope_ctx=ctx;state=5;MEIO io={NULL,guard,pull,inject,offer,take};int rc=me_start(&edge,&io,owner,0xc612e601u,lm,peers,pm,time64());if(rc){(void)vn_stop();return rc;}return 0;}
int vn_step(void){if(!own_thread()||state!=5)return EIO;if(!guard(NULL,route_owner)){(void)vn_stop();return EIO;}int rc=vl_step();if(rc==EBUSY||rc==EAGAIN)return rc;if(!rc)rc=me_step(&edge,time64());if(rc){(void)vn_stop();return rc;}return 0;}
int vn_stop(void){if(!own_thread()||!state)return EIO;state=6;__atomic_store_n(&io_enabled,0,__ATOMIC_RELEASE);me_stop(&edge);scope=NULL;scope_ctx=NULL;return vns_stop(&stop_proof,vl_stop,cfg_close);}
int vn_quiesced(void){return own_thread()&&state==6&&vns_quiesced(&stop_proof)&&!edge.active&&!__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE);}
