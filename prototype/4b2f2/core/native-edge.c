#include "native-edge.h"
static int pull(void *ctx,uint8_t *p,size_t cap,size_t *n){
 struct native_edge *e=ctx;*n=0;
 if(!e->started||e->fault)return ECANCELED;
 int rc=e->backend.pull(e->backend.ctx,p,cap,n);
 if(rc==EAGAIN&&!*n)return rc;
 if(rc||*n<14||*n>cap){explicit_bzero(p,cap);*n=0;e->fault=1;return ECANCELED;}
 return 0;
}
static int inject(void *ctx,const uint8_t *p,size_t n){
 struct native_edge *e=ctx;if(!e->started||e->fault)return ECANCELED;
 if(!p||n<14||n>VF_MAX){e->fault=1;return ECANCELED;}
 /* Version 27 demonstrated 64..1434 byte native frames. Pad smaller
    frames with zeroes; preserve IPv4/ARP length fields. */
 if(n<64){memset(e->padded,0,sizeof e->padded);memcpy(e->padded,p,n);p=e->padded;n=64;}
 int rc=e->backend.inject(e->backend.ctx,p,n);
 explicit_bzero(e->padded,sizeof e->padded);
 if(rc){e->fault=1;return ECANCELED;}
 return 0;
}
void edge_stop(struct native_edge *e,struct vt_ipc *s){
 if(e->started&&s&&s->session==e->frame.session)(void)vt_online(s,0);
 vf_stop(&e->frame);explicit_bzero(e->padded,sizeof e->padded);e->started=0;
}
int edge_start(struct native_edge *e,const struct edge_ops *o,const struct vr_plan *r,struct vt_ipc *s,uint32_t local,uint32_t idx,const uint8_t mac[6],const uint8_t peer[6]){
 if(!e||!o||!o->pull||!o->inject||!r||!s||!mac||!peer)return EINVAL;
 if(e->fault||e->started)return EBUSY;
 int rc=vf_start(&e->frame,r,s,local,idx,mac,peer);if(rc)return rc;
 e->backend=*o;e->io=(struct vf_io){pull,inject,e};e->started=1;return 0;
}
static int result(struct native_edge *e,struct vt_ipc *s,int rc){
 if(e->fault||rc==ECANCELED){edge_stop(e,s);return ECANCELED;}
 return rc;
}
int edge_drain(struct native_edge *e,const struct vr_plan *r,struct vt_ipc *s,unsigned *processed){
 if(!processed)return EINVAL;
 *processed=0;if(!e||!r||!s)return EINVAL;
 if(!e->started||e->fault)return ECANCELED;
 return result(e,s,vf_drain(&e->frame,r,s,&e->io,processed));
}
int edge_receive(struct native_edge *e,const struct vr_plan *r,struct vt_ipc *s){
 if(!e||!r||!s)return EINVAL;
 if(!e->started||e->fault)return ECANCELED;
 return result(e,s,vf_receive(&e->frame,r,s,&e->io));
}
