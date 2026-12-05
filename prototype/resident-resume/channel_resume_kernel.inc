#include "../../resident-resume/channel_resume.h"
/* Worker is paused, life lock held, no user exchange outstanding. No
 * re-opening a revoked/closed channel, even if the original map matches. */
int ch_resume_sync(Channel *c,GManager *g,const struct vr_plan *route,CHIdentity i,uint64_t now,uint32_t wake,ChannelResume *out){
 if(!out||!c||!g||!c->active||!g->active||revoked(c)||!authorized(c,i)||g->closing||now<c->last||!wake||(wake&3u)!=2u||!c->count||c->count>CR_PEERS||c->count!=g->count||c->lease!=g->lease||c->epoch!=g->epoch||c->owner!=g->route_owner||gm_check(g,route))return ESTALE;
 ChannelResume r={.abi=CR_ABI,.wake=wake,.count=c->count,.lease=c->lease,.epoch=c->epoch,.owner=c->owner};memcpy(r.nonce,c->nonce,16);
 for(unsigned k=0;k<c->count;k++){
  CHPeer *p=&c->peer[k];GPeer *q=&g->peer[k];
  if(p->ip!=q->ip||memcmp(p->key,q->key,32)||p->rx.count>CH_CAP||p->tx.count>CH_CAP||p->rx.head>=CH_CAP||p->tx.head>=CH_CAP||q->count>GM_CAP||q->head>=GM_CAP||p->rx.write_seq<p->rx.read_seq||p->tx.write_seq<p->tx.read_seq||p->rx.write_seq-p->rx.read_seq!=p->rx.count||p->tx.write_seq-p->tx.read_seq!=p->tx.count)return ESTALE;
  r.put[k]=p->rx.write_seq;r.take[k]=p->tx.write_seq;
 }
 if(!cr_valid(&r,wake,c->count,c->lease,c->epoch,c->owner,c->nonce)||revoked(c))return ESTALE;
 for(unsigned k=0;k<c->count;k++){
  CHPeer *p=&c->peer[k];GPeer *q=&g->peer[k];
  c->dropped+=p->rx.count+p->tx.count+(p->native.event.kind!=0);g->cancelled+=q->count;
  explicit_bzero(p->rx.slot,sizeof p->rx.slot);explicit_bzero(p->tx.slot,sizeof p->tx.slot);explicit_bzero(&p->native,sizeof p->native);
  p->rx.head=p->rx.count=p->tx.head=p->tx.count=0;p->rx.read_seq=r.put[k];p->tx.read_seq=r.take[k];
  explicit_bzero(q->slot,sizeof q->slot);q->count=q->head=0;
 }
 explicit_bzero(&c->scratch,sizeof c->scratch);explicit_bzero(&c->event,sizeof c->event);c->last=now;
 if(revoked(c))return ESTALE;
 *out=r;return 0;
}
