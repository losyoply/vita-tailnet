#include "user.h"
static void wipe(void *p,size_t n){volatile uint8_t *v=p;while(n--)*v++=0;}
static int any(const uint8_t *p,size_t n){unsigned a=0;while(n--)a|=*p++;return a!=0;}
static int shape(const uint8_t *p,size_t n){if(!p||n<32||n>U_WIRE)return 0;unsigned t=(unsigned)p[0]|(unsigned)p[1]<<8|(unsigned)p[2]<<16|(unsigned)p[3]<<24;return (t==1&&n==148)||(t==2&&n==92)||(t==3&&n==64)||(t==4&&n>=32);}
static int pending(int rc){return rc==U_WAIT||rc==U_BUSY;}
static int halt(UPump *p,unsigned peer,unsigned stage,int rc){p->fault_peer=peer;p->fault_stage=stage;p->fault_rc=rc;p->state=3;wipe(&p->bind,sizeof p->bind);wipe(&p->scratch,sizeof p->scratch);for(unsigned i=0;i<U_PEERS;i++){wipe(&p->lane[i].rx,sizeof(UStage));wipe(&p->lane[i].tx,sizeof(UStage));}return rc==U_STOP?U_STOP:U_ERR;}
static int guard(UPump *p,uint64_t now){if(p->b.stop(p->b.ctx))return halt(p,U_PEERS,1,U_STOP);if(now<p->last)return halt(p,U_PEERS,2,U_ERR);p->last=now;return U_OK;}
int u_init_count(UPump *p,const UBackend *b,const uint8_t nonce[16],const uint8_t keys[U_PEERS][32],unsigned count,uint64_t now){
 if(!p||!b||!nonce||!keys||p->state||!b->bind||!b->exchange||!b->close||!b->stop||!b->recv||!b->send||!any(nonce,16)||!count||count>U_PEERS)return U_ERR;
 for(unsigned i=0;i<U_PEERS;i++){
  if((i<count)!=any(keys[i],32))return U_ERR;
  if(i<count)for(unsigned j=0;j<i;j++)if(!memcmp(keys[i],keys[j],32))return U_ERR;
 }
 memset(p,0,sizeof *p);p->b=*b;memcpy(p->nonce,nonce,16);memcpy(p->keys,keys,sizeof p->keys);p->count=count;p->start=p->last=now;p->state=1;return U_OK;
}
int u_init(UPump *p,const UBackend *b,const uint8_t nonce[16],const uint8_t keys[U_PEERS][32],uint64_t now){return u_init_count(p,b,nonce,keys,U_PEERS,now);}
int u_bind(UPump *p,uint64_t now){if(!p||p->state!=1)return U_ERR;if(guard(p,now))return U_ERR;UBind *b=&p->bind;wipe(b,sizeof *b);b->abi=U_ABI;b->size=sizeof *b;memcpy(b->nonce,p->nonce,16);int rc=p->b.bind(p->b.ctx,b);/* Even a failed bind may have committed. Close is explicit. */p->close_needed=1;if(p->b.stop(p->b.ctx))return halt(p,U_PEERS,1,U_STOP);if(rc==U_BUSY){wipe(b,sizeof *b);return rc;}if(rc!=U_OK||b->abi!=U_ABI||b->size!=sizeof *b||memcmp(b->nonce,p->nonce,16)||!b->lease||!b->epoch||!b->owner||b->count!=p->count||b->reserved||memcmp(b->key,p->keys,sizeof p->keys))return halt(p,U_PEERS,3,rc);p->lease=b->lease;p->epoch=b->epoch;p->owner=b->owner;wipe(b,sizeof *b);p->state=2;return U_OK;}
static void req(UPump *p,unsigned i,unsigned op){URecord *r=&p->scratch;wipe(r,sizeof *r);r->abi=U_ABI;r->op=op;r->seq=op==U_PUT?p->lane[i].put:p->lane[i].take;r->lease=p->lease;r->epoch=p->epoch;r->owner=p->owner;memcpy(r->nonce,p->nonce,16);memcpy(r->key,p->keys[i],32);}
static int xfer(UPump *p,unsigned i,unsigned op,UStage *s,uint64_t now){ULane *l=&p->lane[i];if((op==U_PUT?l->put:l->take)==UINT32_MAX)return halt(p,i,4,U_ERR);req(p,i,op);URecord *r=&p->scratch;if(op==U_PUT){r->len=(uint32_t)s->len;memcpy(r->bytes,s->bytes,s->len);}int rc=p->b.exchange(p->b.ctx,r);if(p->b.stop(p->b.ctx))return halt(p,i,1,U_STOP);if(rc==U_OK){if(op==U_PUT){l->put++;l->received++;wipe(s,sizeof *s);}else{if(r->abi!=U_ABI||r->op!=U_TAKE||r->seq!=l->take||r->lease!=p->lease||r->epoch!=p->epoch||r->owner!=p->owner||memcmp(r->nonce,p->nonce,16)||memcmp(r->key,p->keys[i],32)||!shape(r->bytes,r->len)||any(r->bytes+r->len,U_WIRE-r->len))return halt(p,i,5,U_ERR);s->len=r->len;s->since=now;memcpy(s->bytes,r->bytes,s->len);l->take++;}}wipe(r,sizeof *r);if(rc!=U_OK&&!pending(rc))return halt(p,i,4,rc);if(pending(rc))l->waits++;return rc;}
static int lane(UPump *p,unsigned i,unsigned outgoing,uint64_t now){ULane *l=&p->lane[i];UStage *s=outgoing?&l->tx:&l->rx;if(p->b.stop(p->b.ctx))return halt(p,i,1,U_STOP);if(s->len&&now-s->since>=U_STALL){wipe(s,sizeof *s);return U_OK;}
 if(outgoing){if(!s->len){int rc=xfer(p,i,U_TAKE,s,now);if(rc<0)return rc;if(rc!=U_OK)return U_OK;}if(p->b.stop(p->b.ctx))return halt(p,i,1,U_STOP);int rc=p->b.send(p->b.ctx,i,s->bytes,s->len);if(rc==U_OK){l->sent++;wipe(s,sizeof *s);}else if(pending(rc))l->waits++;else return halt(p,i,8,rc);}
 else{if(!s->len){size_t n=0;int rc=p->b.recv(p->b.ctx,i,s->bytes,sizeof s->bytes,&n);if(pending(rc)&&!n)return U_OK;if(rc!=U_OK||!shape(s->bytes,n))return halt(p,i,9,rc);s->len=n;s->since=now;}if(p->b.stop(p->b.ctx))return halt(p,i,1,U_STOP);int rc=xfer(p,i,U_PUT,s,now);if(rc<0)return rc;}
 return p->b.stop(p->b.ctx)?halt(p,i,1,U_STOP):U_OK;
}
int u_step(UPump *p,uint64_t now){if(!p||p->state!=2||!p->count||p->count>U_PEERS)return U_ERR;int rc=guard(p,now);if(rc)return rc;for(unsigned j=0;j<p->count;j++){unsigned i=(p->cursor+j)%p->count;rc=lane(p,i,p->turn,now);if(rc)return rc;rc=lane(p,i,!p->turn,now);if(rc)return rc;}p->cursor=(p->cursor+1)%p->count;p->turn^=1;return U_OK;}
int u_idle(const UPump *p){if(!p||p->state!=2)return 0;for(unsigned i=0;i<p->count;i++)if(p->lane[i].rx.len||p->lane[i].tx.len)return 0;return 1;}
int u_close(UPump *p){if(!p||!p->state||p->state==4)return U_ERR;p->state=3;wipe(&p->bind,sizeof p->bind);wipe(&p->scratch,sizeof p->scratch);for(unsigned i=0;i<U_PEERS;i++){wipe(&p->lane[i].rx,sizeof(UStage));wipe(&p->lane[i].tx,sizeof(UStage));}int rc=p->close_needed?p->b.close(p->b.ctx):U_OK;if(rc==U_BUSY)return rc;p->close_needed=0;p->state=4;wipe(p->nonce,16);wipe(p->keys,sizeof p->keys);p->lease=p->epoch=p->owner=0;return rc;}

#include "../../resident-resume/channel_resume_user.inc"
