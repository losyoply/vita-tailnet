#ifndef VT_UNDERLAY_PLAN_H
#define VT_UNDERLAY_PLAN_H
#include "../4b384/network_plan.h"
#define NU_TRAILER (4u+4u*NP_PEERS)
#define NU_MAX (NP_MAX+NU_TRAILER)
typedef struct {unsigned count;uint32_t ip[NP_PEERS];} NURelays;
typedef struct {NPPlan network;NURelays relays;uint8_t scratch[NP_MAX];} NUPlan;
static inline int nu_valid(const NURelays *r){
 if(!r||!r->count||r->count>NP_PEERS)return 0;
 for(unsigned i=0;i<NP_PEERS;i++){
  uint32_t ip=r->ip[i];
  if(i>=r->count){if(ip)return 0;continue;}
  if(!ip||np_tail(ip)||(i&&ip<=r->ip[i-1]))return 0;
 }
 return 1;
}
static inline int nu_contains(const NURelays *r,uint32_t ip){
 if(!nu_valid(r))return 0;
 for(unsigned i=0;i<r->count;i++)if(r->ip[i]==ip)return 1;
 return 0;
}
static inline int nu_decode(const uint8_t *b,size_t n,NUPlan *out){
 if(!out)return 0;
 memset(out,0,sizeof *out);
 if(!b||n<NP_HEADER+NU_TRAILER||n>NU_MAX||memcmp(b,"VTD3",4))return 0;
 size_t end=n-NU_TRAILER;
 out->relays.count=np_be32(b+end);
 for(unsigned i=0;i<NP_PEERS;i++)out->relays.ip[i]=np_be32(b+end+4+4*i);
 if(!nu_valid(&out->relays)||np_be32(b+36)!=out->relays.ip[0])goto fail;
 memcpy(out->scratch,b,end);memcpy(out->scratch,"VTD2",4);
 if(np_decode(out->scratch,end,&out->network)&&out->relays.count<=out->network.count){
  memset(out->scratch,0,sizeof out->scratch);return 1;
 }
fail:memset(out,0,sizeof *out);return 0;
}
/* Every actual underlay socket must match the independently verified
 * baseline. Failure of any endpoint is a failed proof, not a partial pass. */
typedef int (*NUCheck)(void *,uint32_t);
static inline int nu_verify(const NURelays *r,NUCheck check,void *ctx){
 if(!nu_valid(r)||!check)return 0;
 for(unsigned i=0;i<r->count;i++)if(!check(ctx,r->ip[i]))return 0;
 return 1;
}
#endif
