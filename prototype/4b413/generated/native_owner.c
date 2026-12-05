#include "native_owner.h"
#include <errno.h>
#include <string.h>

/* Access serialized by the trusted worker. No ownership transfer or retry
 * while another core is active. Pointer is never exported across IPC. */
static NO *held;
static int nonzero(const uint8_t *b,unsigned n){unsigned a=0;for(unsigned i=0;i<n;i++)a|=b[i];return a!=0;}
static int tail(uint32_t ip){return (ip&0xffc00000u)==0x64400000u;}
static int valid(const NO_Plan *p){
 if(!p||!p->owner||!p->snapshot.generation||p->snapshot.generation==UINT64_MAX||
    !p->snapshot.count||p->snapshot.count>MP_PEERS||!tail(p->snapshot.ip)||!nonzero(p->self_public,32))return 0;
 for(unsigned i=0;i<MP_PEERS;i++){
  const struct cfg_peer *q=&p->snapshot.peers[i];
  if(i>=p->snapshot.count){
   if(q->ip||q->count||nonzero(q->key,32))return 0;
  }else{
   if(!tail(q->ip)||q->ip==p->snapshot.ip||!nonzero(q->key,32)||!memcmp(q->key,p->self_public,32)||q->count>MP_RULES)return 0;
   for(unsigned j=0;j<i;j++)if(q->ip==p->snapshot.peers[j].ip||!memcmp(q->key,p->snapshot.peers[j].key,32))return 0;
  }
  for(unsigned j=0;j<MP_RULES;j++){
   const struct mp_rule *r=&q->rules[j];
   if(j>=q->count){if(r->direction||r->protocol||r->port||r->last)return 0;continue;}
   /* Do not infer outbound authority from the destination-side filter. */
   if(r->direction!=MP_IN||(r->protocol!=6&&r->protocol!=17)||!mp_rule_valid(r))return 0;
   for(unsigned k=0;k<j;k++){
    const struct mp_rule *z=&q->rules[k];
    if(r->protocol==z->protocol&&r->port<=(z->last?z->last:z->port)&&z->port<=(r->last?r->last:r->port))return 0;
   }
  }
 }
 return 1;
}
static int peer_set(const NO *o){
 if(!o->count||o->count>MP_PEERS||cfg_peer_count()!=(int)o->count)return 0;
 for(unsigned i=0;i<o->count;i++)if(!cfg_has_peer(o->peers[i]))return 0;
 return 1;
}
int no_stop(NO *o){
 if(!o)return EINVAL;
 if(held!=o){if(o->state==NO_NEW||o->state==NO_DEAD){o->state=NO_DEAD;return 0;}return EACCES;}
 /* Disable and destroy only the engine initialized by this object. */
 (void)cfg_enable(0);(void)cfg_revoke(o->generation+1);cfg_close();
 if(cfg_ready()||cfg_local_ip())return EIO;
 held=NULL;explicit_bzero(o,sizeof *o);o->state=NO_DEAD;return 0;
}
int no_prepare(NO *o,const NO_Plan *p,NO_KeySource source,void *ctx){
 if(!o||o->state!=NO_NEW||!source||!valid(p))return EINVAL;
 if(held||cfg_local_ip())return EBUSY;
 uint8_t secret[32]={0},pub[32]={0};int rc=source(ctx,secret);
 if(!rc){if(!nonzero(secret,32))rc=EINVAL;else rc=cfg_init(p->snapshot.ip,secret,pub);}
 explicit_bzero(secret,sizeof secret);
 if(rc){explicit_bzero(pub,sizeof pub);o->state=NO_DEAD;return rc;}
 held=o;o->owner=p->owner;o->generation=p->snapshot.generation;o->own=p->snapshot.ip;o->count=p->snapshot.count;for(unsigned i=0;i<o->count;i++)o->peers[i]=p->snapshot.peers[i].ip;o->state=NO_PREPARED;
 int match=!memcmp(pub,p->self_public,32);explicit_bzero(pub,sizeof pub);
 if(!match){(void)no_stop(o);return EACCES;}
 rc=cfg_apply(&p->snapshot);if(!rc)rc=cfg_originate();
 if(rc||cfg_ready()||!peer_set(o)){(void)no_stop(o);return rc?rc:EIO;}
 return 0;
}
int no_check(NO *o,uint64_t owner,uint64_t generation){
 if(!o||held!=o||(o->state!=NO_PREPARED&&o->state!=NO_ENABLED))return ECANCELED;
 if(owner!=o->owner||generation!=o->generation||cfg_local_ip()!=o->own||!peer_set(o)||!!cfg_ready()!=(o->state==NO_ENABLED)){(void)no_stop(o);return ESTALE;}
 return 0;
}
int no_enable(NO *o,uint64_t owner,uint64_t generation){
 int rc=no_check(o,owner,generation);if(rc)return rc;if(o->state!=NO_PREPARED)return EALREADY;
 rc=cfg_enable(1);if(rc||!cfg_ready()){(void)no_stop(o);return rc?rc:EIO;}
 o->state=NO_ENABLED;return 0;
}
