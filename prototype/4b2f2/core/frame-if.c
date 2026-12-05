#include "frame-if.h"
static uint16_t r16(const uint8_t *p){return (uint16_t)((unsigned)p[0]<<8|p[1]);}
static uint32_t r32(const uint8_t *p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
static void w16(uint8_t *p,unsigned v){p[0]=v>>8;p[1]=v;}
static void w32(uint8_t *p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=v>>(24-8*i);}
static int mac_ok(const uint8_t *p){unsigned x=0;for(unsigned i=0;i<6;i++)x|=p[i];return x&&!(p[0]&1);}
static const uint8_t broadcast[6]={255,255,255,255,255,255};
void vf_stop(struct vf_if *f){explicit_bzero(f,sizeof *f);}
int vf_start(struct vf_if *f,const struct vr_plan *r,const struct vt_ipc *s,uint32_t local,uint32_t index,const uint8_t mac[6],const uint8_t peer[6]){
    vf_stop(f);
    if(!cfg_ready()||!s->online||s->core_epoch!=cfg_epoch()||!r->ready||!r->owner||r->count>MP_PEERS||!index||local!=cfg_local_ip()||!mac_ok(mac)||!mac_ok(peer)||!memcmp(mac,peer,6))return EACCES;
    for(unsigned i=0;i<r->count;i++)if(r->pending[i].local!=local||r->pending[i].ifindex!=index||!cfg_has_peer(r->pending[i].dst))return EACCES;
    f->epoch=cfg_epoch();f->route_owner=r->owner;f->session=s->session;f->local=local;f->ifindex=index;memcpy(f->mac,mac,6);memcpy(f->peer_mac,peer,6);f->enabled=1;return 0;
}
static int gate(struct vf_if *f,const struct vr_plan *r,struct vt_ipc *s){
    if(!f->enabled)return ECANCELED;
    if(!cfg_ready()||f->epoch!=cfg_epoch()||!r->ready||f->route_owner!=r->owner||!s->online||f->session!=s->session||s->core_epoch!=f->epoch){
        /* Do not stop a successor's IPC session. Lifecycle owner must also
         * close the gate synchronously before changing native routes. */
        if(s->session==f->session)(void)vt_online(s,0);
        vf_stop(f);return ECANCELED;
    }return 0;
}
static int arp(struct vf_if *f,const struct vr_plan *r,const uint8_t *p,size_t n,const struct vf_io *io){
    if(n<42||n>64||memcmp(p+6,f->mac,6)|| (memcmp(p,broadcast,6)&&memcmp(p,f->peer_mac,6)))return EINVAL;
    const uint8_t *a=p+14;uint32_t src=r32(a+14),dst=r32(a+24);
    if(r16(a)!=1||r16(a+2)!=0x0800||a[4]!=6||a[5]!=4||r16(a+6)!=1||memcmp(a+8,f->mac,6)||src!=f->local||!vr_contains(r,dst))return EACCES;
    uint8_t *b=f->reply;memset(b,0,42);memcpy(b,f->mac,6);memcpy(b+6,f->peer_mac,6);w16(b+12,0x0806);b+=14;
    w16(b,1);w16(b+2,0x0800);b[4]=6;b[5]=4;w16(b+6,2);memcpy(b+8,f->peer_mac,6);w32(b+14,dst);memcpy(b+18,f->mac,6);w32(b+24,src);
    int rc=io->inject(io->ctx,f->reply,42);explicit_bzero(f->reply,sizeof f->reply);return rc;
}
int vf_output(struct vf_if *f,const struct vr_plan *r,struct vt_ipc *s,const uint8_t *p,size_t n,const struct vf_io *io){
    int rc=gate(f,r,s);if(rc)return rc;
    if(!p||!io||!io->inject||n<14||n>VF_MAX)return EINVAL;
    if(r16(p+12)==0x0806)return arp(f,r,p,n,io);
    if(r16(p+12)!=0x0800||n<34||memcmp(p,f->peer_mac,6)||memcmp(p+6,f->mac,6))return EINVAL;
    const uint8_t *ip=p+14;size_t len=r16(ip+2);
    if(ip[0]!=0x45||len<20||len>MP_MTU||len>n-14||(len!=n-14&&n>64)||r32(ip+12)!=f->local||!vr_contains(r,r32(ip+16)))return EACCES;
    if(s->tx.count==VT_CAP)return ENOSPC; /* before crypto consumes nonce */
    rc=cfg_send_ip(ip,len,f->epoch,&f->event);
    if(!rc)rc=vt_kernel_tx(s,&f->event);
    explicit_bzero(&f->event,sizeof f->event);return rc;
}
int vf_drain(struct vf_if *f,const struct vr_plan *r,struct vt_ipc *s,const struct vf_io *io,unsigned *processed){
    *processed=0;if(!io||!io->pull||!io->inject)return EINVAL;
    int rc=gate(f,r,s);if(rc)return rc;
    for(unsigned i=0;i<VF_BATCH;i++){
        if(s->tx.count==VT_CAP)return ENOSPC;
        size_t n=0;rc=io->pull(io->ctx,f->frame,sizeof f->frame,&n);
        if(rc){explicit_bzero(f->frame,sizeof f->frame);return rc==EAGAIN?0:rc;}
        ++*processed;rc=vf_output(f,r,s,f->frame,n,io);explicit_bzero(f->frame,sizeof f->frame);
        /* Invalid frames are dropped; worker yields after bounded batch. */
        if(rc==ECANCELED||rc==ENOSPC)return rc;
    }return 0;
}
int vf_receive(struct vf_if *f,const struct vr_plan *r,struct vt_ipc *s,const struct vf_io *io){
    int rc=gate(f,r,s);if(rc)return rc;if(!io||!io->inject)return EINVAL;
    if(s->tx.count==VT_CAP)return ENOSPC; /* incoming handshake may need reply */
    rc=vt_kernel_rx(s,&f->wire);if(rc)goto done;
    if(f->wire.session!=f->session){rc=ESTALE;goto done;}
    if(!vr_contains(r,cfg_peer_ip(f->wire.key))){rc=EACCES;goto done;}
    rc=cfg_receive_wire(f->wire.key,f->wire.bytes,f->wire.len,f->epoch,&f->event);if(rc)goto done;
    if(f->event.kind==MC_WIRE){if(!vr_contains(r,f->event.ip)){rc=EACCES;goto done;}rc=vt_kernel_tx(s,&f->event);}
    else if(f->event.kind==MC_IP){
        if(f->event.len<20||f->event.len>MP_MTU||!vr_contains(r,f->event.ip)||r32(f->event.bytes+12)!=f->event.ip||r32(f->event.bytes+16)!=f->local){rc=EACCES;goto done;}
        memcpy(f->reply,f->mac,6);memcpy(f->reply+6,f->peer_mac,6);w16(f->reply+12,0x0800);memcpy(f->reply+14,f->event.bytes,f->event.len);
        rc=io->inject(io->ctx,f->reply,14+f->event.len);
    }
done:explicit_bzero(&f->wire,sizeof f->wire);explicit_bzero(&f->event,sizeof f->event);explicit_bzero(f->reply,sizeof f->reply);return rc;
}
