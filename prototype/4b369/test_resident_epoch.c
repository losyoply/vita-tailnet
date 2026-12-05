#include "resident_epoch.h"
#include <stdio.h>
#include <assert.h>
int main(void){
 ResidentEpoch e={0};assert(!re_first(&e,0));
 for(unsigned n=1;n<=512;n++){
  assert(re_stable(&e,n-1));assert(!re_stable(&e,n));
  assert(!re_live(&e,4,n-1));assert(!re_idle(&e,4,0x8c02,n,1));
  assert(!re_resume(&e,4,0x8c02,n,1));assert(e.epoch==n+1);
 }
 ResidentEpoch good={.state=RE_IDLE,.stop_base=512,.epoch=513,.index=4,.idle_flags=0x8c02};
 for(unsigned i=0;i<5;i++){
  e=good;
  if(i==4)e.epoch=UINT64_MAX;
  assert(re_resume(&e,i==0?5:4,i==1?0x8802:0x8c02,i==2?513:512,i==3?0:1)==ESTALE);
  assert(e.state==RE_QUARANTINE);
  assert(re_resume(&e,4,0x8c02,512,1)==ESTALE);
 }
 e=(ResidentEpoch){0};assert(!re_first(&e,0));assert(!re_live(&e,4,0));assert(re_idle(&e,4,0x8c02,0,1)==ESTALE);
 puts("RESIDENT_EPOCH_PASS 512 resident reconnect cycles, unchanged interface, monotonic stop counters, mismatch/overflow quarantine");
}
