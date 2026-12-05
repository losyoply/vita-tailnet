#ifndef VT_NATIVE_RECOVERY_H
#define VT_NATIVE_RECOVERY_H
/* Included after the mailbox lock and native plane definitions. The UI
 * can request removal of ONLY routes from the retained dead owner's plan.
 * Alias writes remain in the explicit manager transaction. */
#include <psp2/kernel/error.h>
static struct {uint32_t cont,alloc,free,rx,deq,ev;uint8_t mac[6];unsigned ready;} sl_driver;
static void sl_capture_driver(const QueryContext *q,uint32_t rx,uint32_t ev,uint32_t deq){
 if(!sl_driver.ready&&owned(q->cont,q->a,q->f,q->mac)&&desc[D_RX]==rx&&desc[D_EVENT]==ev&&desc[D_DEQ]==deq){
  sl_driver.cont=q->cont;sl_driver.alloc=q->a;sl_driver.free=q->f;sl_driver.rx=rx;sl_driver.ev=ev;sl_driver.deq=deq;memcpy(sl_driver.mac,q->mac,6);sl_driver.ready=1;
 }
}
static int sl_driver_live(void){return sl_driver.ready&&owned(sl_driver.cont,sl_driver.alloc,sl_driver.free,sl_driver.mac)&&desc[D_RX]==sl_driver.rx&&desc[D_EVENT]==sl_driver.ev&&desc[D_DEQ]==sl_driver.deq;}
static int sl_exit_confirmed(void){
 unsigned old=__atomic_load_n(&sl_owner_pid,__ATOMIC_ACQUIRE);
 if(!old||!sl_owner_bound||sl_owner_poison||sl_reused()||old!=p90_owner||__atomic_load_n(&sl_owner_dead,__ATOMIC_ACQUIRE)!=old)return 0;
 char title[32]={0};int rc=ksceKernelSysrootGetProcessTitleId((SceUID)old,title,sizeof title);
 /* Do not infer death from a missing main thread or a heartbeat timeout. */
 return (uint32_t)rc==(uint32_t)SCE_KERNEL_ERROR_INVALID_PID&&!sl_reused();
}
static int sl_recovery_guard(void *v,const VtRouteIntent *i){
 SlReadContext *c=v;
 return c&&i&&c->record==&sl_routes&&(sl_routes.phase==VRR_INSTALLED||sl_routes.phase==VRR_PARKED)&&i==&sl_routes.intent&&c->pid>0&&(uint32_t)c->pid!=i->pid&&i->pid==p90_owner&&i->session==p70_session&&i->native==np_epoch&&i->shell==(unsigned)p90_shell&&np_kernel_io()&&c->epoch==np_epoch&&sl_exit_confirmed()&&p69_open&&p69_state==5&&p86_lease.retired&&!p81_unsafe&&!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in&&sl_driver_live();
}
static int sl_recovery_admit(void *v){return sl_recovery_guard(v,&sl_routes.intent);}
static int sl_park_network(SlReadContext *c,unsigned wifi,unsigned virt){
 Detail d={0};return wifi&&virt&&wifi!=virt&&sl_driver_live()&&sl_route_read(c,0,1,"wlan0",&d)&&mr_default(&d,wifi)&&sl_route_read_mask(c,TEST_NET,1,TEST_MASK,"other0",&d)&&network_exact(&d,virt)&&sl_route_read(c,PEER_IP,0,"other0",&d)&&peer_exact(&d,virt);
}
static int sl_park_proof(SlReadContext *c,VtRouteOps *o){
 Detail d={0};const VtRouteIntent *i=&sl_routes.intent;
 return o->guard(c,i)&&(sl_routes.phase==VRR_PARKED||(sl_routes.phase==VRR_INSTALLED&&vrr_verify_fallback(&sl_routes,o)&&sl_route_read(c,i->own,0,"wlan0",&d)&&mr_same(&d,&sl_routes.report.baseline)))&&sl_park_network(c,i->wifi,i->virt)&&o->guard(c,i);
}
static int sl_recover_routes(void *u,SceUID pid,P69Message *m){
 if(m->len||m->own||m->peer||m->session||m->epoch||m->shell)return EINVAL;
 unsigned op=m->op;
 SlReadContext c={.scratch=u,.pid=pid,.epoch=np_epoch,.admit=sl_recovery_admit,.record=&sl_routes};
 if(!sl_recovery_admit(&c))return ESTALE;
 VtRouteOps o={.ctx=&c,.guard=sl_recovery_guard,.read=sl_route_read,.remove=sl_route_remove};
 if(op==P97_RECOVER_ROUTES){if(sl_routes.phase==VRR_PARKED){if(!sl_park_proof(&c,&o))return ESTALE;}else if(!vrr_remove_owned(&sl_routes,&o))return EIO;}
 else if(op==P97_VERIFY_PARKED){if(!sl_park_proof(&c,&o))return ESTALE;}
 else if(op!=P97_RECOVERY_INFO)return EINVAL;
 if(!sl_recovery_admit(&c))return ESTALE;
 /* Return only old public interface/route identity after readback. The
  * journal deliberately remains installed until alias proof and release. */
 memset(m,0,sizeof *m);m->op=op;m->epoch=np_epoch;m->session=p70_session;m->shell=(unsigned)p90_shell;m->own=sl_routes.intent.own;m->peer=(sl_routes.intent.wifi<<16)|sl_routes.intent.virt;
 return ksceKernelMemcpyKernelToUser(u,m,sizeof *m)?EFAULT:0;
}
/* Kernel-only export. Legacy launch controller calls under its start lock
 * with its own recorded old PID/TID, never a PID provided by the UI. */
int vtNativeReleaseOwner(unsigned old,unsigned tid,unsigned shell,void *u){
 SceUID caller=ksceKernelGetProcessId();char title[32]={0};
 if(caller<=0||ksceKernelGetThreadId()!=ksceKernelGetProcessMainThread(caller)||ksceKernelSysrootGetProcessTitleId(caller,title,sizeof title)<0||memcmp(title,"VTBG00003",10))return EACCES;
 if(!p69_enter())return EAGAIN;
 int rc=ESTALE;SlReadContext c={.scratch=u,.pid=caller,.epoch=np_epoch,.admit=sl_recovery_admit,.record=&sl_routes};
 VtRouteOps o={.ctx=&c,.guard=sl_recovery_guard,.read=sl_route_read};
 if(old==p90_owner&&tid==sl_owner_tid&&shell==(unsigned)p90_shell&&p70_session<UINT32_MAX&&sl_recovery_admit(&c)&&sl_park_proof(&c,&o)&&sl_recovery_admit(&c)&&sl_release_owner(old,tid)){
  /* Keep the old route record as the retained-interface identity until
   * the new child claims. No forwarding authority exists in between. */
  p90_owner=0;p69_pid=0;p86_lease.pid=0;rc=0;
 }
 p69_leave();return rc;
}
static int sl_claim_guard(void *v,const VtRouteIntent *i){
 SlReadContext *c=v;
 return c&&i==&sl_routes.intent&&c->record==&sl_routes&&(sl_routes.phase==VRR_INSTALLED||sl_routes.phase==VRR_PARKED)&&c->pid>0&&p90_owner==0&&!sl_owner_bound&&!sl_owner_poison&&!sl_dead()&&!__atomic_load_n(&sl_owner_pid,__ATOMIC_ACQUIRE)&&p69_open&&p69_state==5&&p86_lease.retired&&!p81_unsafe&&!p71_plane.active&&!p71_plane.channel.active&&!p71_plane.edge.active&&!p69_out&&!p69_in&&p70_session==i->session&&np_epoch==i->native&&p90_shell==(int)i->shell&&sl_driver_live();
}
static int sl_claim_admit(void *v){return sl_claim_guard(v,&sl_routes.intent);}
static int sl_claim_retained(void *u,SceUID pid,P69Message *m){
 SlReadContext c={.scratch=u,.pid=pid,.epoch=np_epoch,.admit=sl_claim_admit,.record=&sl_routes};
 if(m->shell!=(unsigned)p90_shell||m->epoch!=np_epoch||m->session||m->own||m->peer||m->len||p70_session==UINT32_MAX||!sl_claim_admit(&c))return ESTALE;
 VtRouteOps o={.ctx=&c,.guard=sl_claim_guard,.read=sl_route_read};
 if(!sl_park_proof(&c,&o)||!sl_claim_admit(&c))return ESTALE;
 unsigned next=p70_session+1,interfaces=(sl_routes.intent.wifi<<16)|sl_routes.intent.virt;
 unsigned op=m->op;
 memset(m,0,sizeof *m);m->op=op;m->session=next;m->epoch=np_epoch;m->shell=(unsigned)p90_shell;m->peer=interfaces;
 if(ksceKernelMemcpyKernelToUser(u,m,sizeof *m))return EFAULT;
 if(op==P97_QUERY_RETAINED)return 0;
 if(!sl_claim_admit(&c)||!sl_bind((unsigned)pid))return ESTALE;
 p90_owner=(unsigned)pid;p69_pid=0;p70_session=next;p90_bind_shell=0;
 p86_lease=(M86Lease){.serial=next,.pid=(unsigned)pid,.last=ksceKernelGetSystemTimeWide()};p69_state=0;p69_sent=p69_received=0;p81_retired=0;
 memset(&p69_plan,0,sizeof p69_plan);memset(&m78_plan,0,sizeof m78_plan);
 return vrr_parked_record(&sl_routes,(unsigned)pid,next,np_epoch,(unsigned)p90_shell,interfaces>>16,interfaces&65535u)?0:EIO;
}
#endif
