#include <assert.h>
#include <stdio.h>
#include "wake_rendezvous.h"
int main(void){
 for(int g=2;g<400002;g+=4){
  assert(wrv_decide(g,g,EAGAIN,0,0)==WRV_WAIT);
  assert(wrv_decide(g,g,-EAGAIN,0,0)==WRV_WAIT);
  assert(wrv_decide(g,-EAGAIN,EAGAIN,0,0)==WRV_WAIT);
  assert(wrv_decide(g,g+4,ESTALE,0,0)==WRV_REBASE);
  assert(wrv_decide(g,g,0,0,0)==WRV_TAKE);
  assert(wrv_decide(g,g,ESTALE,0,0)==WRV_FAIL);
  assert(wrv_decide(g,g,EAGAIN,0,1)==WRV_FAIL);
  assert(wrv_decide(g,g+4,0,1,0)==WRV_FAIL);
  assert(wrv_decide(g,g-1,0,0,0)==WRV_FAIL);
 }
 puts("WAKE_RENDEZVOUS_PASS 100000 generations: wait/rebase/terminal/stop");return 0;
}
