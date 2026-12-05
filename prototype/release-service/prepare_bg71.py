"""Hardware regression bridge: BG70 authenticated nonce pilot, now using
the actual release data plane and two-phase authenticated send acknowledgement.
Deliberately retain BG70's parked lifecycle until the continuous kernel
rearm/cleanup backend exists. Never rewrite BG70 files.
"""
from pathlib import Path
import sys
p=Path(__file__).resolve().parent
base=p.parent/'native-sleep-isolated'
single='--single' in sys.argv
g=base/('generated-bg71-single' if single else 'generated-bg71');g.mkdir(exist_ok=True)
for f in (base/'generated-bg70').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-70.txt','-71.txt'),('VT70-','VT71-'),('0x70,','0x71,'),('vt_attach_bg70.skprx','vt_attach_bg71.skprx'),('vt_event_bg70.suprx','vt_event_bg71.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,old,new):
    x=g/f;t=x.read_text();assert t.count(old)==1,(f,old,t.count(old));x.write_text(t.replace(old,new))
edit('pilot70-wire.h','P69_STATUS=5,P69_LEN','P69_STATUS=5,P71_ACK=6,P69_LEN')
edit('pilot70-wire.h','ip[P69_LEN],reserved[2];','ip[P69_LEN],reserved[2],key[32];')
edit('pilot70-wire.h','sizeof(P69Message)==104','sizeof(P69Message)==136')
edit('pilot70-wire.h','&&!memcmp(a->nonce,b->nonce,P69_BODY);','&&!memcmp(a->nonce,b->nonce,P69_BODY)&&!memcmp(a->key,b->key,32);')
edit('pilot70-kernel.h','#include "../forward-session.h"','#include "../../release-service/data-plane.h"')
edit('pilot70-kernel.h','static uint8_t p69_tx[P69_LEN],p69_rx[P69_LEN];\nstatic FreshForward p69_forward;','static ReleasePlane p71_plane;\nstatic PCPeer p71_peer;\nstatic uint8_t p71_scratch[TF_MTU];')
edit('pilot70-kernel.h','int vtPilot69(void *u,unsigned n){','int vtPilot69(void *u,unsigned bytes){')
edit('pilot70-kernel.h','!u||n!=sizeof(P69Message)','!u||bytes!=sizeof(P69Message)')
edit('pilot70-kernel.h','p69_forward.token.shell','p71_plane.ticket.network.shell')
edit('pilot70-kernel.h','np_real_wake(p69_forward.token.native,m.epoch)','np_real_wake(p71_plane.ticket.network.native,m.epoch)')
edit('pilot70-kernel.h','p69_forward.token.serial','p71_plane.ticket.serial')
edit('pilot70-kernel.h','static void p69_leave(void){__atomic_store_n(&p69_lock,0,__ATOMIC_RELEASE);}','''static void p69_leave(void){__atomic_store_n(&p69_lock,0,__ATOMIC_RELEASE);}
static RSTicket p71_ticket(void){return (RSTicket){p69_plan.session,{p69_plan.epoch,(int32_t)p69_plan.shell,p69_plan.session,1}};}
static RSNetwork p71_network(void){RSNetwork n=p71_ticket().network;n.native=np_kernel_event();n.ready=np_kernel_io()&&p69_open&&p69_state==2;return n;}
static uint64_t p71_now(void){return ksceKernelGetSystemTimeWide()*1000ull;}
''')
edit('pilot70-kernel.h',''' if(m.op==P69_TAKE){if(!p69_out){rc=EAGAIN;goto unlock;}m.len=P69_LEN;memcpy(m.ip,p69_tx,P69_LEN);if(ksceKernelMemcpyKernelToUser(u,&m,sizeof m)){rc=EFAULT;goto unlock;}memset(p69_tx,0,sizeof p69_tx);p69_out=0;p69_sent=1;rc=0;}
 else if(m.op==P69_PUT){if(p69_in||p69_received||!p69_sent||!p69_ip(m.ip,m.len,&p69_plan,1)){rc=EINVAL;goto unlock;}memcpy(p69_rx,m.ip,P69_LEN);p69_in=1;rc=0;}''',''' RSTicket t=p71_ticket();RSNetwork n=p71_network();
 if(m.op==P69_TAKE){if(p69_out||p69_sent){rc=EACCES;goto unlock;}size_t z=0;rc=pc_send(&p71_plane.channel,t,n,0,m.key,p71_scratch,sizeof p71_scratch,&z,p71_now());if(rc)goto unlock;
  if(!p69_ip(p71_scratch,z,&p69_plan,0)){(void)pc_sent(&p71_plane.channel,t,n,0,m.key,PC_DROP,p71_now());memset(p71_scratch,0,sizeof p71_scratch);rc=EAGAIN;goto unlock;}
  m.len=P69_LEN;memcpy(m.ip,p71_scratch,P69_LEN);memset(p71_scratch,0,sizeof p71_scratch);
  if(ksceKernelMemcpyKernelToUser(u,&m,sizeof m)){(void)pc_sent(&p71_plane.channel,t,n,0,m.key,PC_RETRY,p71_now());rc=EFAULT;goto unlock;}p69_out=1;rc=0;}
 else if(m.op==P71_ACK){if(!p69_out||p69_sent){rc=EINVAL;goto unlock;}rc=pc_sent(&p71_plane.channel,t,n,0,m.key,PC_SENT,p71_now());if(!rc){p69_out=0;p69_sent=1;}}
 else if(m.op==P69_PUT){if(p69_received||!p69_sent||!p69_ip(m.ip,m.len,&p69_plan,1)){rc=EINVAL;goto unlock;}rc=pc_receive(&p71_plane.channel,t,n,0,m.key,m.ip,m.len,p71_now());if(!rc)p69_received=1;}''')
edit('pilot70-kernel.h','''static int p69_ready(void *v,FFToken t){P69Native *p=v;return p69_state==2&&p69_plan.epoch==t.native&&p69_plan.shell==(uint32_t)t.shell&&p69_plan.session==t.serial&&owned(p->q->cont,p->q->a,p->q->f,p->q->mac);}
static int p69_retired(void *v,FFToken t){(void)v;(void)t;return !p69_out&&!p69_in;}
static int p69_pull(void *v,FFToken t,uint8_t *p,size_t cap,size_t *n){P69Native *x=v;unsigned z=0;*n=0;if(cap<FRAME_MAX||!p69_ready(v,t))return ESTALE;int rc=dequeue_local(x->q,x->deq,p,&z);if(rc>0){*n=z;return 0;}return rc<0?EIO:EAGAIN;}
static int p69_inject(void *v,FFToken t,const uint8_t *p,size_t n){P69Native *x=v;if(!p69_ready(v,t)||n!=64)return EIO;return inject_local(x->q,x->rx,x->ev,p,(unsigned)n)?0:EIO;}
static int p69_offer(void *v,FFToken t,const uint8_t *p,size_t n){if(!p69_ready(v,t)||!p69_ip(p,n,&p69_plan,0))return EACCES;if(p69_out||p69_sent)return EACCES;memcpy(p69_tx,p,n);p69_out=1;return 0;}
static int p69_take(void *v,FFToken t,unsigned i,uint8_t *p,size_t cap,size_t *n){*n=0;if(i||cap<P69_LEN||!p69_ready(v,t))return EIO;if(!p69_in)return EAGAIN;memcpy(p,p69_rx,P69_LEN);*n=P69_LEN;memset(p69_rx,0,sizeof p69_rx);p69_in=0;p69_received=1;return 0;}''','''static RSNetwork p71_sample(void *v){P69Native *p=v;RSNetwork n=p71_network();if(!owned(p->q->cont,p->q->a,p->q->f,p->q->mac))n.ready=0;return n;}
static int p71_ready(void *v,RSTicket t){RSNetwork n=p71_sample(v);return n.ready&&t.serial==p69_plan.session&&n.native==t.network.native&&n.shell==t.network.shell&&n.link==t.network.link;}
static int p69_pull(void *v,RSTicket t,uint8_t *p,size_t cap,size_t *n){P69Native *x=v;unsigned z=0;*n=0;if(cap<FRAME_MAX||!p71_ready(v,t))return ESTALE;int rc=dequeue_local(x->q,x->deq,p,&z);if(rc>0){*n=z;return 0;}return rc<0?EIO:EAGAIN;}
static int p69_inject(void *v,RSTicket t,const uint8_t *p,size_t n){P69Native *x=v;if(!p71_ready(v,t)||n!=64)return EIO;return inject_local(x->q,x->rx,x->ev,p,(unsigned)n)?0:EIO;}''')
edit('pilot70-kernel.h','p69_forward.state!=FF_PARKED||!np_real_wake(p69_forward.token.native,np_epoch)','p71_plane.active||!np_real_wake(p71_plane.ticket.network.native,np_epoch)')
edit('pilot70-kernel.h','int ok=0;P69Native p={q,rx,ev,deq};FFToken token={np_epoch,0,session};FFBackend b={&p,p69_ready,p69_retired,p69_pull,p69_inject,p69_offer,p69_take};','int ok=0;P69Native p={q,rx,ev,deq};DPBackend b={&p,p71_sample,p69_pull,p69_inject};')
edit('pilot70-kernel.h','''   if(p69_state==1){uint32_t peers[ME_N]={p69_plan.peer};const uint8_t pm[ME_N][6]={{2,0x56,0x54,0x30,2,1}};token.shell=(int)p69_plan.shell;p69_state=2;if(ff_start(&p69_forward,&b,token,p69_plan.own,q->mac,peers,pm,1,i*100u)){p69_state=4;}}
   if(p69_state==2&&ff_step(&p69_forward,token,i*100u))p69_state=4;
   if(p69_state==3||p69_state==4){ok=p69_state==3&&p69_sent&&p69_received&&p69_forward.edge.peer[0].injected==1;ff_park(&p69_forward,token);memset(p69_tx,0,sizeof p69_tx);memset(p69_rx,0,sizeof p69_rx);p69_out=p69_in=0;if(ff_retire(&p69_forward,token))ok=0;p69_state=ok?5:4;p69_leave();break;}''','''   if(p69_state==1){memset(&p71_peer,0,sizeof p71_peer);p71_peer.ip=p69_plan.peer;memcpy(p71_peer.key,p69_plan.key,32);p69_state=2;if(dp_open(&p71_plane,p71_ticket(),p69_plan.own,q->mac,&p71_peer,1,&b,i*100u))p69_state=4;}
   if(p69_state==2&&dp_step(&p71_plane,i*100u))p69_state=4;
   if(p69_state==3||p69_state==4){ok=p69_state==3&&p69_sent&&p69_received&&p71_plane.edge.peer[0].injected==1;if(p71_plane.active&&dp_revoke(&p71_plane,p71_ticket()))ok=0;memset(p71_scratch,0,sizeof p71_scratch);p69_out=p69_in=0;p69_state=ok?5:4;p69_leave();break;}''')
edit('pilot70-kernel.h','me_stop(&p69_forward.edge);memset(p69_tx,0,sizeof p69_tx);memset(p69_rx,0,sizeof p69_rx);','if(p71_plane.active&&dp_revoke(&p71_plane,p71_ticket()))ok=0;memset(p71_scratch,0,sizeof p71_scratch);')
edit('pilot70-user.h','static FFToken pilot_token;','static FFToken pilot_token;\nstatic uint8_t p71_key[32];\nint vt_fp_peer(const uint8_t *key){if(!key||pilot_attempted)return -1;memcpy(p71_key,key,32);return 0;}')
edit('pilot70-user.h','memcpy(pilot_msg.nonce,nonce,P69_BODY);','memcpy(pilot_msg.nonce,nonce,P69_BODY);memcpy(pilot_msg.key,p71_key,32);')
edit('pilot70-user.h','int vt_fp_put(const uint8_t *in,unsigned n)', 'int vt_fp_ack(void){if(!pilot_armed||!pilot_epoch())return -1;return pilot_cmd_wait(P71_ACK)?-1:0;}\nint vt_fp_put(const uint8_t *in,unsigned n)')
edit('CMakeLists.txt','attach.c ../forward-session.c ../../4b413/generated/edge.c','attach.c ../../release-service/data-plane.c ../../release-service/packet-channel.c ../../4b413/generated/edge.c')
edit('CMakeLists.txt','/../fresh-peer69.a','/../release-plane71.a')
edit('CMakeLists.txt','-Wframe-larger-than=1024 -ffreestanding','-Wframe-larger-than=1024 -ffreestanding -Wno-misleading-indentation')
if single:
    edit('multi-wire.h','#define ROUND_COUNT 18u','#define ROUND_COUNT 6u')
    edit('native-local.h','if(success)success=pilot69_worker(&q,rx,ev,deq,3);','if(success)success=pilot69_worker(&q,rx,ev,deq,1);')
    edit('local-launcher.h','tx_ok=wait_io("\\npilot_worker_ready=0x00000003\\n",100,0);','tx_ok=wait_io("\\npilot_worker_ready=0x00000001\\n",100,0);')
    edit('local-launcher.h','fresh_peer_round(fd,3)&&pilot_pass&&pilot_passes==3','fresh_peer_round(fd,1)&&pilot_pass&&pilot_passes==1')
    edit('local-launcher.h','tx_ok&&peer_passes==3','tx_ok&&peer_passes==1')
print('BG71_GENERATED', 'single' if single else 'three epochs')
