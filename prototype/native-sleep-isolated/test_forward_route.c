#include "forward-route.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
typedef struct {FFToken token;unsigned active,alias,quiet,fail_capture,fail_add,foreign,adds,deletes,reads;} Mock;
static Mock m;
static int owner(void *v,const FRPlan *p){Mock *x=v;return x->active&&x->token.serial==p->token.serial&&x->token.native==p->token.native&&x->token.shell==p->token.shell;}
static int alias(void *v,const FRPlan *p,int present){return owner(v,p)&&((Mock*)v)->alias==(unsigned)present;}
static int quiet(void *v,FFToken t){Mock *x=v;return x->quiet&&x->token.serial==t.serial;}
static Detail base(void){return (Detail){.index=3,.link_index=3,.name_match=1,.flags=RF_UP|RF_GATEWAY,.have=RD_DST|RD_MASK|RD_IFA|RD_GW,.ifa=0xc0a83220,.gw=0xc0a83201,.gw_family=2};}
int vt_host_route_capture(HRVita *h,Detail *out){m.reads++;if(m.fail_capture&&h->spec.peer==0x64400103)return ESTALE;assert(!m.alias);*out=h->baseline=base();return 0;}
int vt_host_route_peer_fallback(HRVita *h){m.reads++;return h->state==HR_LIVE||h->state==HR_UNCERTAIN?ESTALE:0;}
int vt_host_route_add(HRVita *h){assert(h->guard(h->ctx,&h->spec,1));m.adds++;if(m.fail_add&&h->spec.peer==0x64400103){if(m.foreign)h->state=HR_UNCERTAIN;return EIO;}h->state=HR_LIVE;return 0;}
int vt_host_route_live(HRVita *h){m.reads++;return h->state==HR_LIVE&&h->guard(h->ctx,&h->spec,0)?0:ESTALE;}
int vt_host_route_remove(HRVita *h){assert(h->guard(h->ctx,&h->spec,1)&&h->state==HR_LIVE);m.deletes++;h->state=HR_CLOSED;return 0;}
static FRPlan plan(FFToken t){return (FRPlan){.token=t,.own=0x64400101,.peers={0x64400102,0x64400103},.control=0x01010101,.relays={.count=1,.ip={0x02020202}},.count=2,.wifi=3,.virt=4};}
int main(void){
 FRProof proof={&m,owner,alias,quiet};
 for(unsigned i=0;i<10000;i++){
  FreshRoute r={0};FFToken t={0,0,1},t2={14,6,2},t3={22,10,3};FRPlan p=plan(t);m=(Mock){.token=t,.active=1,.quiet=1};
  m.fail_capture=1;assert(fr_capture(&r,&p,&proof)==ESTALE&&r.state==FR_EMPTY&&!m.adds);m.fail_capture=0;
  assert(!fr_capture(&r,&p,&proof));assert(fr_install(&r,t)==EACCES&&!m.adds);m.alias=1;assert(!fr_install(&r,t)&&m.adds==2);assert(!fr_live(&r,t));
  m.quiet=0;assert(fr_park(&r,t)==EBUSY&&!m.deletes);m.quiet=1;assert(!fr_park(&r,t)&&m.deletes==2);m.alias=0;
  assert(fr_capture(&r,&p,&proof)==ESTALE);p=plan(t2);m.token=t2;assert(!fr_capture(&r,&p,&proof));m.alias=1;assert(fr_install(&r,t)==EACCES);assert(!fr_install(&r,t2));assert(fr_live(&r,t)==ESTALE);assert(!fr_park(&r,t2));m.alias=0;
  p=plan(t3);m.token=t3;assert(!fr_capture(&r,&p,&proof));m.alias=1;m.fail_add=1;assert(fr_install(&r,t3)==EIO&&r.state==FR_PARKED&&m.deletes==5);
  r=(FreshRoute){0};m=(Mock){.token=t,.active=1,.quiet=1,.fail_add=1,.foreign=1};p=plan(t);assert(!fr_capture(&r,&p,&proof));m.alias=1;assert(fr_install(&r,t)==ESTALE&&r.state==FR_QUARANTINED&&m.deletes==1);assert(fr_park(&r,t)==ESTALE&&m.deletes==1);
 }
 puts("FRESH_ROUTE_PASS 10000 cycles, exact peer route backend contract, stale generation, partial rollback and foreign route quarantine");return 0;
}
