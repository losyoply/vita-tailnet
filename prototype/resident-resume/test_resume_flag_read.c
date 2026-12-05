#include <assert.h>
#include <stdio.h>
#include "resume_flag_read.h"
int main(void){
 for(unsigned high=0;high<65536;high++){
  uint32_t v=0,raw=(high<<16)|0x8802u;
  assert(resume_flag_expected(0x8802,0x8802)==0x8802);
  assert(rf_flags(raw,resume_flag_expected(0x8802,0x8802),&v)==RD_OK&&v==0x8802);
  assert(rf_flags(raw,resume_flag_expected(0x8802,0x8c02),&v)!=RD_OK);
  assert(resume_flag_expected(0x8802,0x8843)==0);
  assert((rf_flags((high<<16)|0x8843,0,&v)==RD_OK)==(high==0));
  RI a={.desc=4,.container=8,.ifnet=12,.index=4,.mtu=1500,.flags=0x8802},b=a;
  FlagObservation x={raw,1},y=x;
  assert(resume_flag_pair(&a,&b,&x,&y,0x8802));
  y.raw^=0x10000;assert(!resume_flag_pair(&a,&b,&x,&y,0x8802));y=x;
  b.index++;assert(!resume_flag_pair(&a,&b,&x,&y,0x8802));b=a;
  assert(!resume_flag_pair(&a,&b,&x,&y,0x8843));
 }
 puts("RESUME_FLAG_READ_PASS 65536 upper-word patterns, exact independent DOWN proof, mismatches denied");
}
