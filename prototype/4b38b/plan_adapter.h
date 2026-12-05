#ifndef VT_PLAN_ADAPTER_H
#define VT_PLAN_ADAPTER_H
#include "../4b384/network_plan.h"
#include "native_owner.h"
/* Validates wire input before translating to the internal owner struct.
 * Scratch supplied by the serialized caller, not a large kernel stack. */
_Static_assert(MP_PEERS==NP_PEERS&&MP_RULES==NP_RULES,"network plan capacity");
typedef struct {NPPlan decoded;NO_Plan owner;} Provision;
static inline int provision_decode(const uint8_t *bytes,size_t len,Provision *out){
 if(!out)return EINVAL;
 memset(out,0,sizeof *out);
 if(!np_decode(bytes,len,&out->decoded))return EINVAL;
 const NPPlan *p=&out->decoded;
 NO_Plan *o=&out->owner;
 o->owner=p->owner;memcpy(o->self_public,p->self,32);
 o->snapshot.generation=p->generation;o->snapshot.ip=p->own;o->snapshot.count=p->count;
 for(unsigned i=0;i<p->count;i++){
  const NPPeer *a=&p->peers[i];struct cfg_peer *b=&o->snapshot.peers[i];
  b->ip=a->ip;memcpy(b->key,a->key,32);b->count=a->count;
  for(unsigned j=0;j<a->count;j++)b->rules[j]=(struct mp_rule){MP_IN,a->rules[j].protocol,a->rules[j].first,a->rules[j].last};
 }
 return 0;
}
#endif
