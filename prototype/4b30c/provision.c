#include "contract.h"
#include "scheduler.h"
/* Worker-only preparation. Genuine random source is required. No fixed
 * key fallback. File export belongs to the future exclusive-create worker. */
int pv_prepare(const PV *p,uint8_t out[PUB_SIZE]){uint8_t secret[32]={0},pub[32]={0};struct cfg_snapshot s={0};int rc=EINVAL;if(!p||!out)return rc;memset(out,0,PUB_SIZE);
 if(!pv_nonzero(p->nonce,16)||!pv_nonzero(p->keys[0],32)||!pv_nonzero(p->keys[1],32)||!memcmp(p->keys[0],p->keys[1],32))goto done;
 if(tnshim_be_random_genuine(secret,sizeof secret)!=0){rc=EIO;goto done;}
 rc=cfg_init(PV_LOCAL,secret,pub);explicit_bzero(secret,sizeof secret);if(rc)goto done;
 if(!pv_public(p,pub,out)){rc=EACCES;goto close;}
 s.generation=1;s.ip=PV_LOCAL;s.count=2;
 for(unsigned i=0;i<2;i++){struct cfg_peer *q=&s.peers[i];q->ip=PV_A+i;memcpy(q->key,p->keys[i],32);q->count=4;q->rules[0]=(struct mp_rule){MP_IN,6,6001+i};q->rules[1]=(struct mp_rule){MP_OUT,6,5001+i};q->rules[2]=(struct mp_rule){MP_IN,17,6001+i};q->rules[3]=(struct mp_rule){MP_OUT,17,5001+i};}
 rc=cfg_apply(&s);if(!rc)rc=cfg_enable(1);if(!rc)goto done;
close:cfg_close();memset(out,0,PUB_SIZE);
done:explicit_bzero(secret,sizeof secret);explicit_bzero(pub,sizeof pub);explicit_bzero(&s,sizeof s);return rc;}
