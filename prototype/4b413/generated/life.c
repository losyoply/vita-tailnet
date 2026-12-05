#include "life.h"
extern int gm_check(GManager *,const struct vr_plan *);
static int any(const uint8_t *p,size_t n){unsigned a=0;while(n--)a|=*p++;return a!=0;}
static uint32_t target(const MultiLife *m){return __atomic_load_n(&m->target,__ATOMIC_ACQUIRE);}
int ml_stopped(const MultiLife *m){return !m||__atomic_load_n(&m->stop,__ATOMIC_ACQUIRE)!=0;}
void ml_event(MultiLife *m,uint32_t pid){if(m&&pid&&pid==target(m)){__atomic_store_n(&m->stop,1,__ATOMIC_RELEASE);ch_revoke(&m->channel,pid);}}
void ml_kill(MultiLife *m){if(!m)return;__atomic_store_n(&m->stop,1,__ATOMIC_RELEASE);ch_close(&m->channel,m->g);if(m->g&&m->g->active&&m->g->lease==m->lease)gm_stop(m->g);explicit_bzero(m->nonce,sizeof m->nonce);explicit_bzero(&m->scratch,sizeof m->scratch);m->g=NULL;m->r=NULL;m->thread=0;m->start=m->last=0;m->state=ML_DEAD;}
static int match(MultiLife *m,CHIdentity i){return i.title_ok&&i.pid&&i.pid==target(m)&&i.thread&&i.thread==m->thread;}
int ml_arm(MultiLife *m,GManager *g,const struct vr_plan *r,CHIdentity i,const uint8_t n[16],uint64_t now){
 if(!m||!g||!n||!any(n,16)||!i.pid||!i.thread||!i.title_ok)return EINVAL;
 if(m->state!=ML_FRESH||ml_stopped(m))return ESTALE;
 if(gm_check(g,r))return ESTALE;
 m->g=g;m->r=r;m->lease=g->lease;m->thread=i.thread;m->start=m->last=now;memcpy(m->nonce,n,16);__atomic_store_n(&m->target,i.pid,__ATOMIC_RELEASE);m->state=ML_ARMED;return 0;
}
static int gate(MultiLife *m,CHIdentity i,uint64_t now,int user){
 if(!m||m->state==ML_FRESH||m->state==ML_DEAD)return ESTALE;
 if(user&&!match(m,i))return EACCES;
 if(ml_stopped(m)||!match(m,i)||now<m->last||m->g->lease!=m->lease||gm_check(m->g,m->r)){ml_kill(m);return ESTALE;}m->last=now;return 0;
}
static int after(MultiLife *m,int rc){if(ml_stopped(m)||!m->g||!m->g->active||(m->state==ML_BOUND&&!m->channel.active)){ml_kill(m);return ESTALE;}return rc;}
int ml_bind(MultiLife *m,CHIdentity i,void *u,size_t n,const CHCopy *cp,uint64_t now){
 int rc=gate(m,i,now,1);if(rc)return rc;
 if(m->state!=ML_ARMED)return EBUSY;
 if(!u||n!=sizeof(MLBind)||!cp||!cp->in||!cp->out)return EINVAL;
 MLBind *b=&m->scratch;explicit_bzero(b,sizeof *b);rc=EFAULT;
 if(cp->in(b,u,n)||ml_stopped(m))goto done;
 rc=EINVAL;if(b->abi!=CH_ABI||b->size!=sizeof *b||memcmp(b->nonce,m->nonce,16)||b->lease||b->epoch||b->owner||b->count||b->reserved||any(&b->key[0][0],sizeof b->key))goto done;
 rc=ch_open(&m->channel,m->g,m->r,i,m->nonce,now);if(rc){ml_kill(m);return rc;}
 m->state=ML_BOUND;b->lease=m->channel.lease;b->epoch=m->channel.epoch;b->owner=m->channel.owner;b->count=m->channel.count;
 for(unsigned j=0;j<b->count;j++)memcpy(b->key[j],m->channel.peer[j].key,32);
 if(ml_stopped(m)||cp->out(u,b,n)||ml_stopped(m)){ml_kill(m);return ESTALE;}
 rc=0;
done:explicit_bzero(b,sizeof *b);return after(m,rc);
}
int ml_exchange(MultiLife *m,CHIdentity i,void *u,size_t n,const CHCopy *cp,uint64_t now){int rc=gate(m,i,now,1);if(rc)return rc;if(m->state!=ML_BOUND)return EACCES;return after(m,ch_user(&m->channel,m->g,m->r,i,u,n,cp,now));}
int ml_owner_close(MultiLife *m,CHIdentity i,uint64_t now){int rc=gate(m,i,now,1);if(rc)return rc;ml_kill(m);return 0;}
int ml_poll(MultiLife *m,CHIdentity i,uint64_t now){return gate(m,i,now,0);}
int ml_step(MultiLife *m,CHIdentity i,uint64_t now){int rc=gate(m,i,now,0);if(rc)return rc;if(m->state!=ML_BOUND)return EAGAIN;return after(m,ch_step(&m->channel,m->g,m->r,i,now));}
int ml_offer(MultiLife *m,CHIdentity i,const uint8_t *p,size_t n,uint64_t now){int rc=gate(m,i,now,0);if(rc)return rc;if(m->state!=ML_BOUND)return EAGAIN;return after(m,gm_offer(m->g,m->r,p,n,now));}
int ml_native(MultiLife *m,CHIdentity i,uint32_t ip,GEvent *out,uint64_t now){if(!out)return EINVAL;explicit_bzero(out,sizeof *out);int rc=gate(m,i,now,0);if(rc)return rc;if(m->state!=ML_BOUND)return EAGAIN;rc=after(m,ch_native(&m->channel,m->g,m->r,i,ip,out,now));if(rc)explicit_bzero(out,sizeof *out);return rc;}
