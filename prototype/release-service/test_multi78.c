#include "multi78-wire.h"
#include <assert.h>
#include <stdio.h>
static Multi78Plan plan;
static void w16(uint8_t *p,unsigned x){p[0]=x>>8;p[1]=x;}
static void w32(uint8_t *p,uint32_t x){w16(p,x>>16);w16(p+2,x);}
static size_t fixture(uint8_t *b,unsigned count){memset(b,0,NU_MAX);memcpy(b,"VTD3",4);b[4]=1;b[20]=1;w32(b+28,0x64400101);w32(b+32,0xc0000201);w32(b+36,0xc0000202);b[40]=99;w16(b+72,count);unsigned z=76;for(unsigned i=0;i<count;i++){w32(b+z,0x64400102+i);b[z+4]=i+1;w16(b+z+36,1);z+=40;b[z]=17;w16(b+z+2,48252);w16(b+z+4,48252);z+=6;}w32(b+z,1);w32(b+z+4,0xc0000202);return z+NU_TRAILER;}
int main(void){uint8_t b[NU_MAX];for(unsigned i=0;i<10000;i++){unsigned n=i%5+1;size_t z=fixture(b,n);assert(m78_decode(&plan,b,z)&&plan.plan.network.count==n);for(unsigned j=0;j<n;j++){uint8_t key[32]={0};key[0]=j+1;assert(m78_lane(&plan,j,key));assert(!m78_lane(&plan,n,key));assert(plan.peers[j].rule[0].first==48252);if(n>1)assert(!m78_lane(&plan,(j+1)%n,key));}assert(!m78_decode(&plan,b,z-1));z=fixture(b,5);b[76+46+4]=1;assert(!m78_decode(&plan,b,z));}puts("MULTI78_PLAN_PASS 10000 one-to-five-lane strict plan cycles");}
