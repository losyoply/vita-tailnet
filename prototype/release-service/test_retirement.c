#include "retirement.h"
#include <assert.h>
#include <stdio.h>
int main(void){for(unsigned i=0;i<100000;i++){
 RSNetwork start={0,0,1,1},sleep={9,1,2,0},wake={14,6,3,1};RSTicket t={1,start};Retirement r={0};assert(rt_begin(&r,t));RTProof p={.now=sleep};assert(rt_poll(&r,p)==RT_WAIT&&!rt_mutate(&r,p));p.native_revoked=p.workers_gone=p.transport_gone=1;assert(rt_poll(&r,p)==RT_WAIT&&r.phase==RT_DRAINED);
 p.now=wake;p.descriptor_exact=p.alias_known=p.routes_known=1;assert(rt_poll(&r,p)==RT_BEGIN_CLEAN&&rt_mutate(&r,p));p.now=(RSNetwork){17,9,4,0};assert(!rt_mutate(&r,p)&&rt_poll(&r,p)==RT_REVOKE_CLEAN&&r.phase==RT_UNSAFE);assert(!rt_begin(&r,t));
 r=(Retirement){0};assert(rt_begin(&r,t));p.now=wake;p.routes_known=0;assert(rt_poll(&r,p)==RT_BLOCKED&&!rt_mutate(&r,p));
 r=(Retirement){0};assert(rt_begin(&r,t));p.routes_known=1;p.workers_gone=0;assert(rt_poll(&r,p)==RT_WAIT);p.workers_gone=1;assert(rt_poll(&r,p)==RT_BEGIN_CLEAN);assert(rt_complete(&r,p,1,1)&&rt_poll(&r,p)==RT_FINISHED);assert(rt_begin(&r,(RSTicket){2,wake}));p.now.link=4;assert(rt_poll(&r,p)==RT_BEGIN_CLEAN);assert(rt_complete(&r,p,1,1));
 }puts("RETIREMENT_PASS 100000 cycles: active sleep, stale cleanup, foreign route, same-wake link reconnect, fresh retirement");}
