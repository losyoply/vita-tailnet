#include "route_batch.h"
#include <assert.h>
#include <stdio.h>
/* Mock the hardware-proven single-route backend, including ambiguity.
 * Each slot has separate state. A foreign replacement is never deleted. */
static unsigned routes[NP_PEERS],adds,removes,fault,mode;
static unsigned slot(HRVita *r){return r->spec.peer-0x64400102u;}
static int pre(HRVita *r){return routes[slot(r)]?ESTALE:0;}
static int fallback(HRVita *r){return routes[slot(r)]?ESTALE:0;}
static int add(HRVita *r){
 unsigned i=slot(r);assert(!routes[i]);adds++;
 if(adds==fault&&mode==1)return EIO;
 if(adds==fault&&mode==2){routes[i]=2;r->state=HR_UNCERTAIN;return EIO;}
 routes[i]=1;r->state=HR_LIVE;
 return adds==fault&&mode==3?EIO:0;
}
static int live(HRVita *r){return routes[slot(r)]==1?0:ESTALE;}
static int remove_route(HRVita *r){
 unsigned i=slot(r);
 if(routes[i]!=1){r->state=HR_UNCERTAIN;return ESTALE;}
 assert(r->state==HR_LIVE);routes[i]=0;r->state=HR_CLOSED;removes++;return 0;
}
static const RouteBatchOps ops={pre,fallback,add,live,remove_route};
static int guard(void *v,const HRSpec *s,int quiet){(void)quiet;return rb_owns(v,s);}
static uint32_t peers[NP_PEERS];
static HRVita primary(void){
 HRVita p={0};p.spec=(HRSpec){0x64400101,0x64400102,2,0,7};
 p.baseline.index=p.baseline.link_index=2;p.baseline.name_match=1;p.baseline.flags=RF_UP|RF_GATEWAY;p.baseline.have=RD_DST|RD_MASK|RD_IFA|RD_GW|RD_IFP;p.baseline.ifa=0xc0a80102;p.baseline.gw_family=2;p.baseline.gw=0xc0a80101;
 return p;
}
static void reset(void){memset(routes,0,sizeof routes);adds=removes=fault=mode=0;}
static void setup(RouteBatch *b,unsigned n){
 HRVita p=primary();memset(b,0,sizeof *b);assert(!rb_prepare(b,&p,peers,n,&ops));assert(!rb_bind(b,4,guard,b));
 for(unsigned i=0;i<n;i++){assert(rb_owns(b,&b->entries[i].spec));assert(b->entries[i].spec.peer==peers[i]);}
}
int main(void){
 for(unsigned i=0;i<NP_PEERS;i++)peers[i]=0x64400102+i;
 unsigned cases=0;
 for(unsigned n=1;n<=NP_PEERS;n++){
  RouteBatch b;reset();setup(&b,n);assert(!rb_add(&b,&ops)&&!rb_live(&b,&ops));assert(adds==n);assert(!rb_remove(&b,&ops)&&removes==n);
  for(unsigned f=1;f<=n;f++)for(unsigned m=1;m<=3;m++){
   reset();setup(&b,n);fault=f;mode=m;assert(rb_add(&b,&ops)&&!b.ready);
   for(unsigned i=0;i<n;i++)assert(routes[i]==((m==2&&i==f-1)?2u:0u));
   cases++;
  }
  reset();setup(&b,n);routes[n-1]=2;assert(rb_add(&b,&ops)==ESTALE&&adds==0);
  reset();setup(&b,n);assert(!rb_add(&b,&ops));routes[n-1]=2;assert(rb_live(&b,&ops)==ESTALE);assert(rb_remove(&b,&ops));assert(routes[n-1]==2&&removes==n-1);
 }
 printf("ROUTE_BATCH_PASS 1..%u peers; %u injected add failures, foreign-route preservation and exact cleanup\n",NP_PEERS,cases);
 unsigned transitions=0;
 for(unsigned a=1;a<(1u<<NP_PEERS);a++)for(unsigned b=1;b<(1u<<NP_PEERS);b++){
  RouteBatch first={0},second={0};HRVita p=primary();
  uint32_t ip[NP_PEERS];unsigned n=0;
  reset();
  for(unsigned i=0;i<NP_PEERS;i++)if(a&(1u<<i))ip[n++]=peers[i];
  assert(!rb_prepare(&first,&p,ip,n,&ops)&&!rb_bind(&first,4,guard,&first)&&!rb_add(&first,&ops));
  assert(!rb_live(&first,&ops)&&!rb_remove(&first,&ops));
  for(unsigned i=0;i<NP_PEERS;i++)assert(!routes[i]);
  n=0;p.spec.owner++;
  for(unsigned i=0;i<NP_PEERS;i++)if(b&(1u<<i))ip[n++]=peers[i];
  assert(!rb_prepare(&second,&p,ip,n,&ops)&&!rb_bind(&second,4,guard,&second)&&!rb_add(&second,&ops)&&!rb_live(&second,&ops));
  for(unsigned i=0;i<NP_PEERS;i++)assert(routes[i]==!!(b&(1u<<i)));
  assert(!rb_remove(&second,&ops));
  for(unsigned i=0;i<NP_PEERS;i++)assert(!routes[i]);
  transitions++;
 }
 printf("ROUTE_SELECTION_PASS %u ordered nonempty subset transitions on one virtual interface\n",transitions);
}
