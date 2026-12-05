#include "network_plan.h"
#include <assert.h>
#include <stdio.h>
int main(int argc,char **argv){
 assert(argc==2);FILE *f=fopen(argv[1],"rb");assert(f);
 uint8_t b[NP_MAX+1],copy[NP_MAX+1];size_t n=fread(b,1,sizeof b,f);assert(feof(f)&&!ferror(f));fclose(f);
 NPPlan p;assert(np_decode(b,n,&p)&&p.count==4&&p.own==0x64400101&&p.generation==1);
 assert(p.peers[0].count==2&&p.peers[0].rules[0].protocol==6&&p.peers[0].rules[0].first==1&&p.peers[0].rules[0].last==65535);
 assert(p.peers[1].count==2&&p.peers[1].rules[1].first==8080&&p.peers[2].count==1&&p.peers[3].count==0);
 for(size_t i=0;i<n;i++)assert(!np_decode(b,i,&p));
 for(unsigned i=0;i<7;i++){
  memcpy(copy,b,n);
  switch(i){case 0:copy[0]=0;break;case 1:copy[73]=NP_PEERS+1;break;case 2:copy[75]=1;break;case 3:copy[76+36]=255;break;case 4:copy[76+40]=1;break;case 5:copy[76+41]=1;break;case 6:memcpy(copy+76+52+4,b+76+4,32);break;}
  assert(!np_decode(copy,n,&p));
 }
 memcpy(copy,b,n);copy[n]=0;assert(!np_decode(copy,n+1,&p));
 assert(np_decode(b,n,&p));
 printf("VTD2_PLAN_PASS Rust-to-C %zu bytes, four peers, %zu truncations, 8 invalid records; struct %zu bytes\n",n,n,sizeof p);
}
