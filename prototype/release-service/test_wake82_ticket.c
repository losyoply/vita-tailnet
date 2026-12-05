#include "wake82-ticket.h"
#include "retirement.h"
#include <assert.h>
#include <stdio.h>
int main(void){Retirement r={0};char a[96],b[96];assert(!w82_gate(a,"gate",0));assert(!w82_gate(a,"gate",9));for(unsigned i=1;i<100001;i++){uint32_t e=(i<<3)|6;assert(w82_gate(a,"ux0:data/rearm-82.txt",e));assert(w82_gate(b,"ux0:data/rearm-82.txt",e+8));assert(strcmp(a,b));assert(w82_gate(b,"ux0:data/resume-82.txt",e));assert(strcmp(a,b));RSTicket old={i,{i==1?0:e-8,i==1?0:(int)(4*(i-1)+2),i,1}};RTProof p={.now={e,(int)(4*i+2),i+1,1},.native_revoked=1,.workers_gone=1,.transport_gone=1,.descriptor_exact=1,.alias_known=1,.routes_known=1};assert(rt_begin(&r,old));assert(rt_poll(&r,p)==RT_BEGIN_CLEAN);RTProof stale=p;stale.now.native=old.network.native;assert(!rt_mutate(&r,stale));assert(rt_complete(&r,p,1,1));}puts("WAKE82_TICKET_PASS 100000 sequential retirements; unique epoch gates; stale cleanup rejected");}
