#include "flag_contract.h"
#include <assert.h>
#include <stdio.h>
typedef struct {uint32_t cont[16],net[17];unsigned calls,fail;} Fixture;
static int read_word(void *v,uintptr_t a,uint32_t *out){
 Fixture *f=v;if(++f->calls==f->fail)return 0;
 if(a>=0x2000&&a<0x2040){*out=f->cont[(a-0x2000)/4];return 1;}
 if(a>=0x3000&&a<0x3044){*out=f->net[(a-0x3000)/4];return 1;}
 assert(0);return 0;
}
static Fixture fixture(uint32_t flags){Fixture f={0};f.cont[0]=0x1000;f.cont[12]=0x3000;f.net[0]=0x2000;memcpy(f.net+5,"other0",7);f.net[11]=3;f.net[12]=flags;f.net[16]=1500;return f;}
int main(void){
 uint32_t out=0;
 for(unsigned f=0;f<65536u;f++){
  unsigned c=rf_encode(4,f);int valid=vi_down_verified(0x8802u,f);
  assert(!!c==valid);assert(rf_decode(c,&out)==valid);
  if(valid){assert(out==f);assert(rf_flags(0x12340000u|f,f,&out)==RD_OK&&out==f);}
  assert((rf_flags(f,0,&out)==RD_OK)==((f&0x8802u)==0x8802u));
  assert(rf_flags(0x12340000u|f,0,&out)==RD_FLAGS);
 }
 assert(!rf_encode(3,0x8802));assert(!rf_decode(4,&out));assert(!rf_decode(0x88410004u,&out));
 assert(rf_flags(0x12348c02,0x8802,&out)==RD_FLAGS_OS);
 assert(rf_flags(0x12348c43,0x8c02,&out)==RD_FLAGS_OS);
 RI a={0},b={0};FlagObservation x={0},y={0};Fixture f=fixture(0x8802);
 assert(!rf_capture(read_word,&f,0x1000,0x2000,0,&a,&x));
 f=fixture(0x00018c02);assert(!rf_capture(read_word,&f,0x1000,0x2000,0x8c02,&b,&y));
 assert(ri_idle(&a,&b,&b,3));assert(rf_pair(&b,&b,&y,&y,3,0)==RD_OK);
 assert(rf_pair(&b,&b,&y,&y,4,0)==RD_ROUTE_INDEX);
 FlagObservation changed=y;changed.raw^=0x10000u;assert(rf_pair(&b,&b,&y,&changed,3,0)==RD_STABILITY);
 for(unsigned i=1;i<=8;i++){f=fixture(0x00018c02);f.fail=i;b=(RI){0};assert(rf_capture(read_word,&f,0x1000,0x2000,0x8c02,&b,&y)!=RD_OK&&!b.desc);}
 f=fixture(0x00018c02);f.net[16]=1420;assert(rf_capture(read_word,&f,0x1000,0x2000,0x8c02,&b,&y)==RD_MTU);
 f=fixture(0x00018c02);f.net[0]=0x2004;assert(rf_capture(read_word,&f,0x1000,0x2000,0x8c02,&b,&y)==RD_IF_BACK);
 puts("FLAGS_CONTRACT_PASS all 65536 flags, exact ioctl comparison, strict attach/active, stable word, index, MTU, failed reads");
}
