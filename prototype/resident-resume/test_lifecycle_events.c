#include <assert.h>
#include <stdio.h>
#include "lifecycle_events.h"
int main(void){
 for(unsigned i=0;i<100000;i++){
  LifeEvents l={0};lc_record(&l,LC_STOP,5,10);lc_record(&l,LC_START,6,20);
  assert(!lc_read(&l,LC_KILL,0)&&!lc_read(&l,LC_EXIT,0));
  lc_record(&l,LC_KILL,5,12);lc_record(&l,LC_EXIT,6,25);lc_record(&l,LC_KILL,6,24);
  assert(lc_read(&l,LC_KILL,0)&&lc_read(&l,LC_KILL,1)==5&&lc_read(&l,LC_KILL,2)==12);
  assert(lc_read(&l,LC_EXIT,1)==6&&lc_read(&l,LC_EXIT,2)==25);
  assert(lc_read(&l,LC_STOP,1)==5&&lc_read(&l,LC_START,1)==6);
 }
 puts("LIFECYCLE_EVENT_PASS 100000 sequences; distinct kill, exit, stop, start");
}
