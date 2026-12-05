#include "resident_diag.h"
#include <assert.h>
#include <stdio.h>
typedef struct {uint32_t cont[16],net[17];unsigned calls,fail;} Fixture;
static int read_word(void *v,uintptr_t a,uint32_t *out){Fixture *f=v;if(++f->calls==f->fail)return 0;if(a>=0x2000&&a<0x2040){*out=f->cont[(a-0x2000)/4];return 1;}if(a>=0x3000&&a<0x3044){*out=f->net[(a-0x3000)/4];return 1;}assert(0);return 0;}
static Fixture fixture(void){Fixture f={0};f.cont[0]=0x1000;f.cont[12]=0x3000;f.net[0]=0x2000;memcpy(f.net+5,"other0",7);f.net[11]=3;f.net[12]=0x8802;f.net[16]=1500;return f;}
int main(void){RI a={0},b={0};Fixture f=fixture();assert(!rd_capture(read_word,&f,0x1000,0x2000,&a));assert(f.calls==8);
 const unsigned expected[]={RD_CONT_READ,RD_IFP_READ,RD_IF_BACK_READ,RD_NAME_READ,RD_NAME_READ,RD_INDEX_READ,RD_FLAGS_READ,RD_MTU_READ};
 for(unsigned i=1;i<=8;i++){f=fixture();f.fail=i;b=(RI){0};assert(rd_capture(read_word,&f,0x1000,0x2000,&b)==expected[i-1]&&!b.desc);}
 for(unsigned flags=0;flags<=65535;flags++){f=fixture();f.net[12]=flags;unsigned rc=rd_capture(read_word,&f,0x1000,0x2000,&b);assert((rc==RD_OK)==((flags&0x8802)==0x8802));if(!rc){assert((rd_pair(&b,&b,3,1)==RD_OK)==((flags&0x41)==0x41));assert((rd_pair(&b,&b,3,0)==RD_OK)==(!(flags&0x41)));assert(rd_pair(&b,&b,4,1)==RD_ROUTE_INDEX);}}
 f=fixture();f.cont[0]=0x1004;assert(rd_capture(read_word,&f,0x1000,0x2000,&b)==RD_CONT_BACK);f=fixture();f.cont[12]=0x2000;assert(rd_capture(read_word,&f,0x1000,0x2000,&b)==RD_IFP_SHAPE);f=fixture();f.net[0]=0x2004;assert(rd_capture(read_word,&f,0x1000,0x2000,&b)==RD_IF_BACK);f=fixture();f.net[5]^=1;assert(rd_capture(read_word,&f,0x1000,0x2000,&b)==RD_NAME);f=fixture();f.net[11]=0;assert(rd_capture(read_word,&f,0x1000,0x2000,&b)==RD_INDEX);f=fixture();f.net[16]=0;assert(rd_capture(read_word,&f,0x1000,0x2000,&b)==RD_MTU);b=a;b.flags^=0x400;assert(rd_pair(&a,&b,3,0)==RD_STABILITY);puts("RESIDENT_DIAG_PASS 8 failed reads, 65536 flags, field and route-index attribution");return 0;}
