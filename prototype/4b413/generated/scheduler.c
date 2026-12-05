#include "scheduler.h"
/* New narrow trusted wrappers in generated config. No external command or
 * peer-supplied time/permission accepted. */
extern int cfg_clock(uint64_t);
extern int cfg_key(uint32_t,uint8_t[32]);
extern int cfg_validate_ip(const uint8_t *,size_t);
static GPeer *find(GManager *g,uint32_t ip){for(unsigned i=0;i<g->count;i++)if(g->peer[i].ip==ip)return &g->peer[i];return NULL;}
void gm_stop(GManager *g){if(g){uint64_t lease=g->lease;explicit_bzero(g,sizeof *g);g->lease=lease;}}
static int plan_matches(GManager *g,const struct vr_plan *r){
 if(!r||!r->ready||r->owner!=g->route_owner||r->count!=g->count||r->count>MP_PEERS)return 0;
 unsigned seen=0;for(unsigned i=0;i<r->count;i++){const struct vr_entry *e=&r->pending[i];GPeer *p=find(g,e->dst);if(!p||e->owner!=r->owner||e->local!=g->local||e->ifindex!=g->ifindex)return 0;unsigned bit=1u<<(p-g->peer);if(seen&bit)return 0;seen|=bit;}
 return 1;
}
static int gate(GManager *g,const struct vr_plan *r){if(!g||!g->active)return ECANCELED;if(!cfg_ready()||cfg_epoch()!=g->epoch||cfg_local_ip()!=g->local||!plan_matches(g,r)){gm_stop(g);return ESTALE;}return 0;}
int gm_start(GManager *g,const struct vr_plan *r){
 if(!g)return EINVAL;
 if(g->active)return EBUSY;
 gm_stop(g);if(g->lease==UINT64_MAX)return EOVERFLOW;
 if(!cfg_ready()||!r||!r->ready||!r->owner||!r->count||r->count>MP_PEERS||r->count!=(unsigned)cfg_peer_count())return EACCES;
 g->local=cfg_local_ip();g->ifindex=r->pending[0].ifindex;g->epoch=cfg_epoch();g->route_owner=r->owner;
 for(unsigned i=0;i<r->count;i++){const struct vr_entry *e=&r->pending[i];if(!g->ifindex||e->local!=g->local||e->ifindex!=g->ifindex||e->owner!=r->owner||e->dst==g->local||find(g,e->dst)||cfg_key(e->dst,g->peer[i].key)){gm_stop(g);return EACCES;}g->peer[i].ip=e->dst;g->count++;}
 ++g->lease;g->active=1;return 0;
}
static int clock_gate(GManager *g,const struct vr_plan *r,uint64_t now){int rc=gate(g,r);if(rc)return rc;rc=cfg_clock(now);if(rc)gm_stop(g);return rc;}
static void pop(GPeer *p){explicit_bzero(&p->slot[p->head],sizeof p->slot[0]);p->head=(p->head+1)%GM_CAP;p->count--;}
/* Worker only, under the same life lock as ch_step and gm_offer.
 * Cancels only plaintext that has never been submitted to encryption. */
int gm_cancel_pending(GManager *g,const struct vr_plan *r,uint64_t now){
 int rc=clock_gate(g,r,now);if(rc)return rc;
 for(unsigned i=0;i<g->count;i++)if(g->peer[i].count>GM_CAP||g->peer[i].head>=GM_CAP)return ESTALE;
 g->closing=1;
 for(unsigned i=0;i<g->count;i++){GPeer *q=&g->peer[i];g->cancelled+=q->count;while(q->count)pop(q);}
 return 0;
}
int gm_offer(GManager *g,const struct vr_plan *r,const uint8_t *p,size_t n,uint64_t now){
 int rc=clock_gate(g,r,now);if(rc)return rc;if(g->closing)return ECANCELED;GPacket m;
 if(!gp_parse(p,n,&m)||m.src!=g->local){g->denied++;return EINVAL;}
 GPeer *q=find(g,m.dst);if(!q){g->denied++;return EACCES;}
 rc=cfg_validate_ip(p,n);if(rc){g->denied++;return rc;}
 if(q->count==GM_CAP){g->full++;return ENOSPC;}
 GSlot *s=&q->slot[(q->head+q->count)%GM_CAP];explicit_bzero(s,sizeof *s);s->expiry=now+GM_TTL_MS;s->len=(uint16_t)n;memcpy(s->bytes,p,n);q->count++;g->queued++;return 0;
}
static int event_check(GManager *g,GEvent *out){
 struct cfg_event *e=&out->event;if(e->kind==MC_NONE){explicit_bzero(out,sizeof *out);return 0;}
 GPeer *q=find(g,e->ip);if(!q||e->epoch!=g->epoch||memcmp(e->key,q->key,32)||!e->len||e->len>MP_WIRE_MAX||(e->kind!=MC_WIRE&&e->kind!=MC_IP)){explicit_bzero(out,sizeof *out);gm_stop(g);return EIO;}
 if(e->kind==MC_IP){GPacket m;if(!gp_parse(e->bytes,e->len,&m)||m.src!=q->ip||m.dst!=g->local){explicit_bzero(out,sizeof *out);g->denied++;return EACCES;}}
 out->lease=g->lease;out->owner=g->route_owner;return 0;
}
int gm_check(GManager *g,const struct vr_plan *r){return gate(g,r);}
int gm_step_mask(GManager *g,const struct vr_plan *r,uint64_t now,unsigned mask,GEvent *out){
 if(!out)return EINVAL;
 explicit_bzero(out,sizeof *out);int rc=clock_gate(g,r,now);if(rc)return rc;
 if(g->closing){for(unsigned i=0;i<g->count;i++)if(g->peer[i].count)return ESTALE;return 0;}
 /* One event per call. Each peer gets its turn even if another is waiting
    on a handshake or has filled its private queue. No busy-spin/retries here. */
 for(unsigned i=0;i<g->count;i++){
  unsigned j=g->cursor;GPeer *q=&g->peer[j];g->cursor=(j+1)%g->count;
  if(!(mask&(1u<<j)))continue;
  while(q->count&&now>=q->slot[q->head].expiry){pop(q);g->expired++;}
  rc=cfg_poll_wire(q->ip,g->epoch,&out->event);if(rc){g->errors++;explicit_bzero(out,sizeof *out);return rc;}
  if(out->event.kind!=MC_NONE)return event_check(g,out);
  if(!q->count)continue;
  GSlot *s=&q->slot[q->head];rc=cfg_send_ip(s->bytes,s->len,g->epoch,&out->event);
  if(rc==EAGAIN){g->waits++;continue;} /* ONLY before encryption, see manager generation */
  pop(q); /* any other error is terminal for this datagram, never retry */
  if(rc==EACCES){g->denied++;explicit_bzero(out,sizeof *out);continue;}
  if(rc){g->errors++;explicit_bzero(out,sizeof *out);return rc;}
  if(out->event.kind!=MC_WIRE){gm_stop(g);explicit_bzero(out,sizeof *out);return EIO;}
  rc=event_check(g,out);if(!rc)g->emitted++;return rc;
 }return 0;
}
int gm_receive(GManager *g,const struct vr_plan *r,const uint8_t key[32],const uint8_t *p,size_t n,uint64_t now,GEvent *out){
 if(!out)return EINVAL;
 explicit_bzero(out,sizeof *out);int rc=clock_gate(g,r,now);if(rc)return rc;
 if(!key||!p||n<4||n>MP_WIRE_MAX){g->denied++;return EINVAL;}
 GPeer *q=NULL;for(unsigned i=0;i<g->count;i++)if(!memcmp(key,g->peer[i].key,32))q=&g->peer[i];if(!q){g->denied++;return EACCES;}
 rc=cfg_receive_wire(key,p,n,g->epoch,&out->event);if(rc){g->denied++;explicit_bzero(out,sizeof *out);return rc;}
 return event_check(g,out);
}
int gm_current(GManager *g,const struct vr_plan *r,const GEvent *out){
 if(gate(g,r)||!out||out->lease!=g->lease||out->owner!=g->route_owner||out->event.epoch!=g->epoch||!out->event.len||out->event.len>MP_WIRE_MAX)return 0;
 GPeer *p=find(g,out->event.ip);return p&&!memcmp(p->key,out->event.key,32)&&(out->event.kind==MC_WIRE||out->event.kind==MC_IP);
}

int gm_step(GManager *g,const struct vr_plan *r,uint64_t now,GEvent *out){return gm_step_mask(g,r,now,(1u<<MP_PEERS)-1u,out);}
