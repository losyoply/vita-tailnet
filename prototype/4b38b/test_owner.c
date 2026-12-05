#include "plan_adapter.h"
#include <assert.h>
#include <stdio.h>
static Provision provision;
static uint8_t bytes[NP_MAX],key[32];
static unsigned reads;
static void w16(uint8_t *p,unsigned n){p[0]=n>>8;p[1]=n;}
static void w32(uint8_t *p,uint32_t n){w16(p,n>>16);w16(p+2,n);}
static int source(void *v,uint8_t out[32]){reads++;memset(out,*(uint8_t*)v,32);return 0;}
static void dead(const NO *o){assert(o->state==NO_DEAD&&!o->owner&&!o->generation&&!o->count&&!cfg_ready()&&!cfg_local_ip()&&!cfg_peer_count());}
static size_t fixture(unsigned n){
 memset(bytes,0,sizeof bytes);memcpy(bytes,"VTD2",4);bytes[4]=7;bytes[20]=1;
 w32(bytes+28,0x64400101);w32(bytes+32,0xc0000201);w32(bytes+36,0xc0000202);
 assert(!tnshim_init());struct mp_node temp;memset(key,17,32);
 assert(!mp_init_key(&temp,0x64400101,key));memcpy(bytes+40,temp.pub,32);mp_fini(&temp);
 w16(bytes+72,n);size_t off=NP_HEADER;
 for(unsigned i=0;i<n;i++){
  w32(bytes+off,0x64400102+i);memset(key,35+i,32);
  assert(!mp_init_key(&temp,0x64400102+i,key));memcpy(bytes+off+4,temp.pub,32);mp_fini(&temp);
  w16(bytes+off+36,2);off+=40;
  bytes[off]=6;w16(bytes+off+2,21);w16(bytes+off+4,23);off+=6;
  bytes[off]=17;w16(bytes+off+2,8000+i*10);w16(bytes+off+4,8009+i*10);off+=6;
 }
 explicit_bzero(key,sizeof key);tnshim_fini();return off;
}
int main(void){
 uint8_t good=17,bad=19;
 for(unsigned n=1;n<=NP_PEERS;n++){
  size_t len=fixture(n);
  for(size_t j=0;j<len;j++)assert(provision_decode(bytes,j,&provision)==EINVAL);
  assert(!provision_decode(bytes,len,&provision));
  NO_Plan *p=&provision.owner;assert(p->snapshot.count==n);
  NO o={0},other={0};unsigned before=reads;
  assert(!no_prepare(&o,p,source,&good)&&o.count==n&&!cfg_ready()&&reads==before+1);
  assert(no_prepare(&other,p,source,&good)==EBUSY&&reads==before+1);
  assert(!no_stop(&other)&&cfg_local_ip()==p->snapshot.ip);
  assert(!no_enable(&o,p->owner,p->snapshot.generation)&&cfg_ready());
  for(unsigned i=0;i<n;i++){
   uint32_t ip=p->snapshot.peers[i].ip;
   assert(cfg_allowed(ip,MP_IN,6,22)&&!cfg_allowed(ip,MP_IN,6,24));
   assert(cfg_allowed(ip,MP_IN,17,8000+i*10)&&!cfg_allowed(ip,MP_OUT,17,8000+i*10));
  }
  assert(no_check(&o,p->owner,p->snapshot.generation+1)==ESTALE);dead(&o);
  o=(NO){0};assert(no_prepare(&o,p,source,&bad)==EACCES);dead(&o);
  for(unsigned cycle=0;cycle<10;cycle++){
   o=(NO){0};assert(!no_prepare(&o,p,source,&good)&&!no_enable(&o,p->owner,p->snapshot.generation));
   assert(!no_stop(&o));dead(&o);
  }
 }
 size_t len=fixture(5);assert(!provision_decode(bytes,len,&provision));
 for(unsigned i=0;i<6;i++){
  NO o={0};NO_Plan copy=provision.owner;unsigned before=reads;
  switch(i){
   case 0:copy.snapshot.count=6;break;
   case 1:copy.snapshot.peers[4].ip=copy.snapshot.peers[0].ip;break;
   case 2:memcpy(copy.snapshot.peers[4].key,copy.snapshot.peers[0].key,32);break;
   case 3:copy.snapshot.peers[4].rules[0].direction=MP_OUT;break;
   case 4:copy.snapshot.peers[4].rules[1].last=1;break;
   case 5:copy.snapshot.peers[4].rules[2].last=1;break;
  }
  assert(no_prepare(&o,&copy,source,&good)==EINVAL&&reads==before);
 }
 puts("PROVISION_OWNER_PASS 1..5 devices, exact policy ranges, identity binding, 50 clean lifecycle cycles, malformed plans and revocation");
 return 0;
}
