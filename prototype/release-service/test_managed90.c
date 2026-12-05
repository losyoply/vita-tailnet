#include "managed90-lifecycle.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 for(unsigned i=1;i<=100000;i++){
  assert(m90_next_serial(i,i+1)&&!m90_next_serial(i,i)&&!m90_next_serial(i,i+2));
  assert(m90_shell_bind((int)(i*4-2),(int)(i*4+2)));
  assert(!m90_shell_bind((int)(i*4-2),(int)(i*4-2)));
  for(unsigned b=0;b<64;b++){
   int same=b&1,wake=b&2,retired=b&4,routes=b&8,changed=b&16,unsafe=b&32;
   unsigned r=m90_action(same,wake,retired,routes,changed,unsafe);
   assert(r==(unsafe||(changed&&!routes)?M90_BLOCK:!retired?M90_HOLD:wake?M90_WAKE:same?M90_SAME:M90_HOLD));
  }
 }
 assert(!m90_next_serial(UINT32_MAX,0));
 puts("MANAGED90_POLICY_PASS 6400000 combinations; monotonic session and wake binding");
}
