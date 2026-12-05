#include "managed91-policy.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 for(unsigned i=1;i<100000;i++){
  uint32_t prior=(i<<3)|6u,target=((i+1)<<3)|6u,next=((i+2)<<3)|6u;
  assert(m91_new_candidate(prior,prior,target));
  assert(!m91_new_candidate(prior,target,target));
  assert(!m91_new_candidate(prior,target,next&~2u));
  assert(m91_new_candidate(prior,target,next));
  for(unsigned b=0;b<4;b++){
   assert(m91_interrupted(target,(int)next,b&1,b&2)==(b?M91_FATAL:M91_RETRY_WAKE));
   assert(m91_interrupted(target,(int)target,b&1,b&2)==M91_FATAL);
  }
 }
 puts("MANAGED91_WAKE_PASS 99999 generations: repeated wake, stale gate, mutation fence");
}
