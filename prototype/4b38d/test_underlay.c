#include "underlay_plan.h"
#include <assert.h>
#include <stdio.h>
static NUPlan p;
static unsigned checked,bad;
static int probe(void *ctx,uint32_t ip){
 NURelays *r=ctx;assert(checked<r->count&&ip==r->ip[checked]);return ++checked!=bad;
}
int main(int argc,char **argv){
 assert(argc==2);FILE *f=fopen(argv[1],"rb");assert(f);
 uint8_t b[NU_MAX+1],copy[NU_MAX+1];size_t n=fread(b,1,sizeof b,f);assert(feof(f)&&!ferror(f));fclose(f);
 assert(nu_decode(b,n,&p)&&p.network.count==4&&p.relays.count==3);
 assert(p.relays.ip[0]==0xc0000202u&&p.relays.ip[1]==0xc0000205u&&p.relays.ip[2]==0xc0000209u);
 for(size_t i=0;i<n;i++)assert(!nu_decode(b,i,&p));
 size_t end=n-NU_TRAILER;
 for(unsigned i=0;i<8;i++){
  memcpy(copy,b,n);
  switch(i){case 0:copy[3]='2';break;case 1:copy[end+3]=0;break;case 2:copy[end+3]=6;break;
  case 3:memcpy(copy+end+8,copy+end+4,4);break;case 4:copy[end+8]=100;copy[end+9]=64;break;
  case 5:copy[end+23]=1;break;case 6:copy[39]^=1;break;case 7:memset(copy+end+8,0,4);break;}
  assert(!nu_decode(copy,n,&p));
 }
 assert(nu_decode(b,n,&p));
 for(bad=0;bad<=p.relays.count;bad++){
  checked=0;assert(nu_verify(&p.relays,probe,&p.relays)==!bad);
  assert(checked==(bad?bad:p.relays.count));
 }
 assert(!nu_contains(&p.relays,0xc0000203u));
 printf("VTD3_UNDERLAY_PASS %zu bytes, 4 peer identities, 3 unique endpoints; %zu truncations, 8 malformed records, each endpoint independently checked\n",n,n);
}
