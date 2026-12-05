#ifndef VT_DYNAMIC_PLAN_H
#define VT_DYNAMIC_PLAN_H
#include "control.h"
#include "plan_adapter.h"
#include "underlay_plan.h"
#include "host_route.h"
typedef struct {NO_Plan plan;uint8_t nonce[16];uint32_t control,relay;NURelays relays;} DCPlan;
/* Serialized start owns this scratch for the whole decode. */
static Provision plan_scratch;static NUPlan nu_scratch;
static inline int dc_decode(const uint8_t *b,size_t n,DCPlan *out){
 if(!out||!nu_decode(b,n,&nu_scratch))return 0;
 memcpy(nu_scratch.scratch,b,n-NU_TRAILER);memcpy(nu_scratch.scratch,"VTD2",4);
 if(provision_decode(nu_scratch.scratch,n-NU_TRAILER,&plan_scratch))return 0;
 memset(nu_scratch.scratch,0,sizeof nu_scratch.scratch);
 memset(out,0,sizeof *out);
 out->plan=plan_scratch.owner;
 memcpy(out->nonce,plan_scratch.decoded.nonce,16);
 out->control=plan_scratch.decoded.control;out->relay=plan_scratch.decoded.relay;out->relays=nu_scratch.relays;
 return 1;
}
#endif
