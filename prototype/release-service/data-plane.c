#include "data-plane.h"
#include <errno.h>
static int guard(void *v,uint64_t serial){ReleasePlane *d=v;return d->active&&d->ticket.serial==serial&&pc_live(&d->channel,d->ticket,d->backend.sample(d->backend.ctx));}
static int pull(void *v,uint8_t *p,size_t cap,size_t *n){ReleasePlane *d=v;*n=0;if(!guard(v,d->ticket.serial))return ESTALE;return d->backend.pull(d->backend.ctx,d->ticket,p,cap,n);}
static int inject(void *v,const uint8_t *p,size_t n){ReleasePlane *d=v;if(!guard(v,d->ticket.serial))return ESTALE;return d->backend.inject(d->backend.ctx,d->ticket,p,n);}
static int offer(void *v,const uint8_t *p,size_t n){ReleasePlane *d=v;return pc_offer(&d->channel,d->ticket,d->backend.sample(d->backend.ctx),p,n);}
static int take(void *v,unsigned i,uint8_t *p,size_t cap,size_t *n){ReleasePlane *d=v;return pc_take(&d->channel,d->ticket,d->backend.sample(d->backend.ctx),i,p,cap,n);}
int dp_open(ReleasePlane *d,RSTicket t,uint32_t own,const uint8_t mac[6],const PCPeer *peers,unsigned count,const DPBackend *b,uint64_t now){
 if(!d||d->active||!b||!b->sample||!b->pull||!b->inject||!mac||!peers||!count||count>ME_N)return EINVAL;
 RSNetwork n=b->sample(b->ctx);if(n.ready!=1||n.native!=t.network.native||n.shell!=t.network.shell||n.link!=t.network.link)return ESTALE;
 int rc=pc_open(&d->channel,t,own,peers,count);if(rc)return rc;
 d->backend=*b;d->ticket=t;d->active=1;memset(&d->edge,0,sizeof d->edge);
 uint32_t ips[ME_N]={0};uint8_t pm[ME_N][6]={{0}};static const uint8_t peer_mac[6]={2,0x56,0x54,0x30,2,1};for(unsigned i=0;i<count;i++){ips[i]=peers[i].ip;memcpy(pm[i],peer_mac,6);}
 MEIO io={d,guard,pull,inject,offer,take};rc=me_start_count(&d->edge,&io,t.serial,own,mac,ips,pm,count,now);if(rc)dp_revoke(d,t);return rc;
}
int dp_revoke(ReleasePlane *d,RSTicket t){if(!d||!d->active||!pc_live(&d->channel,t,t.network))return ESTALE;d->active=0;me_stop(&d->edge);return pc_revoke(&d->channel,t);}
int dp_step(ReleasePlane *d,uint64_t now){if(!d||!d->active)return ESTALE;if(!guard(d,d->ticket.serial)){(void)dp_revoke(d,d->ticket);return ESTALE;}int rc=me_step(&d->edge,now);if(rc||!guard(d,d->ticket.serial)){(void)dp_revoke(d,d->ticket);return rc?rc:ESTALE;}return 0;}
