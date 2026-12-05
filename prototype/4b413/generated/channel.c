#include "channel.h"
extern int gm_check(GManager *,const struct vr_plan *);
extern int gm_step_mask(GManager *,const struct vr_plan *,uint64_t,unsigned,GEvent *);
static int any(const uint8_t *p,size_t n){unsigned a=0;while(n--)a|=*p++;return a!=0;}
static int shape(const uint8_t *p,size_t n){if(n<4||n>MP_WIRE_MAX)return 0;unsigned t=(unsigned)p[0]|(unsigned)p[1]<<8|(unsigned)p[2]<<16|(unsigned)p[3]<<24;return (t==1&&n==148)||(t==2&&n==92)||(t==3&&n==64)||(t==4&&n>=32);}
static uint32_t pid(const Channel *c){return __atomic_load_n(&c->pid,__ATOMIC_ACQUIRE);}
static int revoked(const Channel *c){return __atomic_load_n(&c->revoked,__ATOMIC_ACQUIRE)!=0;}
void ch_revoke(Channel *c,uint32_t p){if(c&&p&&p==pid(c))__atomic_store_n(&c->revoked,1,__ATOMIC_RELEASE);}
static int identity(CHIdentity i){return i.pid&&i.thread&&i.title_ok;}
static int authorized(const Channel *c,CHIdentity i){return identity(i)&&i.pid==pid(c)&&i.thread==c->thread;}
void ch_close(Channel *c,GManager *g){
 if(!c)return;
 uint64_t lease=c->lease;
 __atomic_store_n(&c->revoked,1,__ATOMIC_RELEASE);__atomic_store_n(&c->pid,0,__ATOMIC_RELEASE);
 /* Keep atomic fields atomic even when the process event callback races.
    Reuse of a Channel requires the prior callback to be quiesced by owner. */
 explicit_bzero(c->peer,sizeof c->peer);explicit_bzero(&c->scratch,sizeof c->scratch);explicit_bzero(&c->event,sizeof c->event);explicit_bzero(c->nonce,sizeof c->nonce);
 c->epoch=c->owner=c->started=c->last=0;c->thread=c->active=c->count=c->cursor=c->turn=0;c->dropped=c->rx_wait=c->tx_wait=0;
 if(g&&g->active&&g->lease==lease)gm_stop(g);
}
int ch_open(Channel *c,GManager *g,const struct vr_plan *r,CHIdentity i,const uint8_t nonce[16],uint64_t now){
 if(!c||!g||!nonce||!identity(i)||!any(nonce,16))return EINVAL;
 if(c->active)return EBUSY;
 if(gm_check(g,r)||!g->lease||g->lease<=c->lease)return ESTALE;
 /* Owner must unregister/quiesce old callbacks before rearming. */
 c->lease=g->lease;c->epoch=g->epoch;c->owner=g->route_owner;c->started=c->last=now;c->thread=i.thread;c->count=g->count;memcpy(c->nonce,nonce,16);
 for(unsigned j=0;j<c->count;j++){c->peer[j].ip=g->peer[j].ip;memcpy(c->peer[j].key,g->peer[j].key,32);}
 __atomic_store_n(&c->revoked,0,__ATOMIC_RELEASE);__atomic_store_n(&c->pid,i.pid,__ATOMIC_RELEASE);c->active=1;return 0;
}
static int gate(Channel *c,GManager *g,const struct vr_plan *r,CHIdentity i,uint64_t now,int user){
 if(!c||!c->active)return ECANCELED;
 if(user&&!authorized(c,i))return EACCES; /* never copy on wrong owner */
 if(revoked(c)||!authorized(c,i)||now<c->last||gm_check(g,r)||g->lease!=c->lease||g->epoch!=c->epoch||g->route_owner!=c->owner){ch_close(c,g);return ESTALE;}
 c->last=now;return 0;
}
static CHPeer *bykey(Channel *c,const uint8_t *k){for(unsigned j=0;j<c->count;j++)if(!memcmp(c->peer[j].key,k,32))return &c->peer[j];return NULL;}
static CHPeer *byip(Channel *c,uint32_t ip){for(unsigned j=0;j<c->count;j++)if(c->peer[j].ip==ip)return &c->peer[j];return NULL;}
static int envelope(Channel *c,CHRecord *m){return m->abi==CH_ABI&&m->lease==c->lease&&m->epoch==c->epoch&&m->owner==c->owner&&!memcmp(m->nonce,c->nonce,16);}
static void pop(CHRing *q){explicit_bzero(&q->slot[q->head],sizeof q->slot[0]);q->head=(q->head+1)%CH_CAP;q->count--;q->read_seq++;}
static int enqueue(Channel *c,CHPeer *p,CHRing *q,const uint8_t *b,size_t n,unsigned op){
 if(!shape(b,n))return EINVAL;
 if(q->write_seq==UINT32_MAX)return EOVERFLOW;
 if(q->count==CH_CAP)return EAGAIN;
 CHRecord *m=&q->slot[(q->head+q->count)%CH_CAP];explicit_bzero(m,sizeof *m);m->abi=CH_ABI;m->op=op;m->seq=q->write_seq;m->len=n;m->lease=c->lease;m->epoch=c->epoch;m->owner=c->owner;memcpy(m->nonce,c->nonce,16);memcpy(m->key,p->key,32);memcpy(m->bytes,b,n);q->count++;q->write_seq++;return 0;
}
int ch_user(Channel *c,GManager *g,const struct vr_plan *r,CHIdentity i,void *u,size_t n,const CHCopy *cp,uint64_t now){
 int rc=gate(c,g,r,i,now,1);if(rc)return rc;
 if(!u||n!=sizeof(CHRecord)||!cp||!cp->in||!cp->out)return EINVAL;
 CHRecord *m=&c->scratch;explicit_bzero(m,sizeof *m);rc=EFAULT;
 if(cp->in(m,u,n)||revoked(c))goto done;
 rc=EINVAL;if(!envelope(c,m)||m->len>MP_WIRE_MAX||any(m->bytes+m->len,MP_WIRE_MAX-m->len))goto done;
 CHPeer *p=bykey(c,m->key);if(!p){rc=EACCES;goto done;}
 if(m->op==CH_PUT){if(m->seq!=p->rx.write_seq)goto done;rc=enqueue(c,p,&p->rx,m->bytes,m->len,CH_PUT);}
 else if(m->op==CH_TAKE){if(m->seq!=p->tx.read_seq||m->len)goto done;rc=EAGAIN;if(!p->tx.count)goto done;rc=EFAULT;if(cp->out(u,&p->tx.slot[p->tx.head],n)||revoked(c))goto done;pop(&p->tx);rc=0;}
done:explicit_bzero(m,sizeof *m);if(revoked(c)||rc==EOVERFLOW){ch_close(c,g);return ESTALE;}return rc;
}
static int publish(Channel *c,GManager *g,const struct vr_plan *r){
 GEvent *e=&c->event;if(!e->event.kind)return 0;
 CHPeer *p=byip(c,e->event.ip);if(!p||!gm_current(g,r,e)||memcmp(e->event.key,p->key,32)||revoked(c))return ESTALE;
 if(e->event.kind==MC_WIRE)return enqueue(c,p,&p->tx,e->event.bytes,e->event.len,CH_TAKE);
 if(e->event.kind!=MC_IP||p->native.event.kind)return EIO;
 p->native=*e;return 0;
}
static int inbound(Channel *c,GManager *g,const struct vr_plan *r,uint64_t now,int *worked){
 for(unsigned j=0;j<c->count;j++){CHPeer *p=&c->peer[c->cursor];c->cursor=(c->cursor+1)%c->count;if(!p->rx.count)continue;
  /* Reserve BOTH possible output kinds for this peer before decryption. */
  if(p->tx.count==CH_CAP||p->native.event.kind){c->rx_wait++;continue;}
  CHRecord *m=&p->rx.slot[p->rx.head];int rc=gm_receive(g,r,m->key,m->bytes,m->len,now,&c->event);pop(&p->rx);*worked=1;
  /* Expected malformed/unauthorized/replayed wire inputs are drops.
     Internal resource or lifecycle errors are not disguised as bad packets. */
  if(rc){if(!g->active||(rc!=EINVAL&&rc!=EACCES&&rc!=ENOENT&&rc!=EEXIST))return rc;c->dropped++;return 0;}
  return publish(c,g,r);
 }return 0;
}
static int outbound(Channel *c,GManager *g,const struct vr_plan *r,uint64_t now,int *worked){
 unsigned mask=0;for(unsigned j=0;j<c->count;j++)if(c->peer[j].tx.count<CH_CAP)mask|=1u<<j;else c->tx_wait++;
 int rc=gm_step_mask(g,r,now,mask,&c->event);if(rc)return rc;
 if(c->event.event.kind){*worked=1;return publish(c,g,r);}return 0;
}
int ch_step(Channel *c,GManager *g,const struct vr_plan *r,CHIdentity i,uint64_t now){
 int rc=gate(c,g,r,i,now,0);if(rc)return rc;
 int worked=0;unsigned first=c->turn++&1u;
 rc=first?outbound(c,g,r,now,&worked):inbound(c,g,r,now,&worked);
 if(!rc&&!worked)rc=first?inbound(c,g,r,now,&worked):outbound(c,g,r,now,&worked);
 explicit_bzero(&c->event,sizeof c->event);if(rc||revoked(c)){ch_close(c,g);return rc?rc:ESTALE;}return 0;
}
int ch_native(Channel *c,GManager *g,const struct vr_plan *r,CHIdentity i,uint32_t ip,GEvent *out,uint64_t now){
 if(!out)return EINVAL;
 explicit_bzero(out,sizeof *out);int rc=gate(c,g,r,i,now,0);if(rc)return rc;
 CHPeer *p=byip(c,ip);if(!p)return EACCES;if(!p->native.event.kind)return EAGAIN;
 if(!gm_current(g,r,&p->native)||revoked(c)){ch_close(c,g);return ESTALE;}
 *out=p->native;explicit_bzero(&p->native,sizeof p->native);if(revoked(c)){explicit_bzero(out,sizeof *out);ch_close(c,g);return ESTALE;}return 0;
}

#include "../../resident-resume/channel_resume_kernel.inc"
