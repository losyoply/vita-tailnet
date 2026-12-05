#include <assert.h>
#include <stdio.h>
#include "../4b40a/sleep_retire.h"
#include "../4b356/idle.h"
int main(void){
 assert(vi_down_verified(0x8802,0x8802));assert(!vi_down_verified(0x8802,0x8843));
 assert(!vi_down_verified(0x8802,0x8800));
 for(unsigned i=0;i<100000;i++){
  unsigned event=4*i+6;
  assert(sr_candidate(event-4,event,1,0,1,0,1,1));
  assert(!sr_candidate(event-4,event,1,0,0,0,1,1));
  assert(sr_retired(1,event,event,WL_ALREADY_DOWN,1,1,1,1,1,1,0,0,0));
  assert(!sr_retired(1,event,event,WL_ALREADY_DOWN,1,0,1,1,1,1,0,0,0));
  assert(!sr_retired(1,event,event,WL_ALREADY_DOWN,1,1,0,1,1,1,0,0,0));
  assert(!sr_retired(1,event,event+4,WL_ALREADY_DOWN,1,1,1,1,1,1,0,0,0));
  assert(!sr_retired(1,event,event,WL_ALREADY_DOWN,1,1,1,1,1,1,1,0,0));
  assert(!sr_retired(1,event,event,WL_SKIP,1,1,1,1,1,1,0,0,0));
 }
 puts("SHARED_WIFI_RETRY_PASS 100000 generations, already-down cleanup, no unverified rearm");
}
