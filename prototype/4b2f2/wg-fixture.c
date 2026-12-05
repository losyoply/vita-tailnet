#ifndef VT_ISOLATED_FIXTURE
#error "Diagnostic only"
#endif
#include "core/native-edge.h"
#include "multi-wire.h"
#include "wg-fixture.h"
static struct native_edge edge;
static struct vt_ipc ipc;
static struct vr_plan routes;
static struct cfg_snapshot snap;
static struct cfg_event event;
static struct vt_msg msg;
static uint8_t peer[32],pub[32];
static unsigned active,prepared,started,stage;
unsigned wg_stage(void){return stage;}
static int copy(void *d,const void *p,size_t n){memcpy(d,p,n);return 0;}
static const struct vt_copy cp={copy,copy};
static void request_msg(unsigned op){memset(&msg,0,sizeof msg);msg.abi=VT_ABI;msg.op=op;msg.session=ipc.session;}
static int push(const uint8_t *p,size_t n){
 if(n>sizeof msg.bytes)return 0;
 request_msg(VT_PUSH);msg.len=n;memcpy(msg.key,peer,32);memcpy(msg.bytes,p,n);
 return vt_call(&ipc,1,1,&msg,sizeof msg,&cp)==0;
}
static int export(uint8_t *out,size_t cap,size_t *n,size_t expected){
 *n=0;if(event.kind!=MC_WIRE||event.len!=expected||event.len>cap||memcmp(event.key,peer,32))return 0;
 memcpy(out,event.bytes,event.len);*n=event.len;explicit_bzero(&event,sizeof event);return 1;
}
void wg_stop(void){
 edge_stop(&edge,&ipc);vt_release(&ipc);if(active)cfg_close();
 explicit_bzero(&edge,sizeof edge);explicit_bzero(&ipc,sizeof ipc);explicit_bzero(&routes,sizeof routes);
 explicit_bzero(&snap,sizeof snap);explicit_bzero(&event,sizeof event);explicit_bzero(&msg,sizeof msg);explicit_bzero(peer,sizeof peer);explicit_bzero(pub,sizeof pub);
 active=prepared=started=0;
}
int wg_prepare(const Provision *p){
 uint8_t secret[32]={0};
 if(active||prepared||!p||!mb_nonzero(p->peer_key,32))return 0;
 stage=1;
 if(tnshim_be_random_genuine(secret,sizeof secret)!=0)goto fail;
 stage=2;
 int rc=cfg_init(LOCAL_IP,secret,pub);explicit_bzero(secret,sizeof secret);if(rc)goto fail;
 active=1;
 memcpy(peer,p->peer_key,32);if(!memcmp(peer,pub,32))goto fail;
 snap.ip=LOCAL_IP;snap.generation=1;snap.count=1;snap.peers[0].ip=PEER_IP;memcpy(snap.peers[0].key,peer,32);
 snap.peers[0].count=2;snap.peers[0].rules[0]=(struct mp_rule){MP_IN,17,LOCAL_PORT};snap.peers[0].rules[1]=(struct mp_rule){MP_OUT,17,PEER_PORT};
 stage=4;
 if(cfg_apply(&snap)||cfg_enable(1))goto fail;
 prepared=1;return 1;
fail:explicit_bzero(secret,sizeof secret);wg_stop();return 0;
}
int wg_public(uint8_t out[32]){if(!prepared||!out)return 0;memcpy(out,pub,32);return 1;}
int wg_handshake_start(uint8_t *out,size_t cap,size_t *n){
 stage=5;return prepared&&!started&&!cfg_poll_wire(PEER_IP,cfg_epoch(),&event)&&export(out,cap,n,148);
}
int wg_handshake_finish(const uint8_t *in,size_t len,uint8_t *out,size_t cap,size_t *n){
 stage=6;
 int ok=prepared&&!started&&len==92&&!cfg_receive_wire(peer,in,len,cfg_epoch(),&event)&&export(out,cap,n,32);
 if(ok)stage=8;
 return ok;
}
int wg_start(const struct wg_diag_ops *ops,unsigned idx){
 if(!prepared||started||!ops||idx!=4||stage!=8)return 0;
 stage=9;
 routes=(struct vr_plan){.pending={{PEER_IP,LOCAL_IP,idx,1}},.count=1,.owner=1,.ready=1};
 const struct edge_ops o={ops->pull,ops->inject,ops->ctx};
 if(vt_bind(&ipc,1,1)||vt_online(&ipc,1)||edge_start(&edge,&o,&routes,&ipc,LOCAL_IP,idx,local_mac,peer_mac))return 0;
 started=1;stage=10;return 1;
}
int wg_ingress(const uint8_t *p,size_t n){
 stage=11;if(!started||!push(p,n))return 0;
 stage=12;int ok=edge_receive(&edge,&routes,&ipc)==0&&edge.started;if(ok)stage=13;return ok;
}
int wg_replay_rejected(const uint8_t *p,size_t n){
 if(!started||!push(p,n))return 0;
 int rc=edge_receive(&edge,&routes,&ipc);
 return rc!=0&&edge.started&&!edge.fault;
}
int wg_poll(uint8_t *out,size_t cap,size_t *n){
 *n=0;stage=15;if(!started||!edge.started)return -1;
 unsigned count=0;int rc=edge_drain(&edge,&routes,&ipc,&count);
 if(rc&&rc!=ENOSPC)return -1;
 stage=16;request_msg(VT_TAKE);rc=vt_call(&ipc,1,1,&msg,sizeof msg,&cp);
 if(rc==EAGAIN)return 0;
 if(rc||msg.len>sizeof msg.bytes||msg.len>cap||memcmp(msg.key,peer,32))return -1;
 memcpy(out,msg.bytes,msg.len);*n=msg.len;explicit_bzero(&msg,sizeof msg);stage=18;return 1;
}
