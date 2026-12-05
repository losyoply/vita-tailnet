#include "proof_time.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 for(unsigned wait=0;wait<2000;wait++){
  uint64_t post=1000,sample=post+wait;
  for(unsigned age=0;age<100;age++)
   assert(pt_check(4,4,post,sample,sample+age,1)==(age<=FR_MAX?PT_OK:PT_EXPIRED));
  assert(pt_check(5,4,post,sample,sample,1)==PT_INDEX);
  assert(pt_check(4,4,post,sample,sample,0)==PT_IDENTITY);
  assert(pt_check(4,4,post,post-1,sample,1)==PT_CLOCK);
  assert(pt_check(4,4,post,sample,sample-1,1)==PT_CLOCK);
 }
 puts("PROOF_TIME_PASS 200000 age cases; index, pin and clock failure rejection");
}
