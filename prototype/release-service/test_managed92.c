#include "managed92-watchdog.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 for(uint32_t s=1;s<=100000;s++){
  W92 w;uint32_t t=UINT32_MAX-10000;w92_arm(&w,s,7,t);
  for(unsigned i=0;i<19;i++)assert(!w92_observe(&w,7,t+=1000));
  assert(w92_observe(&w,7,t+=1000));assert(w92_cancelled(&w,s));assert(!w92_cancelled(&w,s+1));
  w92_progress(&w,s,7,t);assert(w92_cancelled(&w,s));
  w92_arm(&w,s+1,15,t);w92_disarm(&w,s);assert(w.armed&&!w92_cancelled(&w,s+1));
  for(unsigned i=0;i<19;i++)assert(!w92_observe(&w,15,t+=1000));
  assert(!w92_observe(&w,-1,t+=1000));assert(!w92_observe(&w,15,t+=120000));assert(!w92_cancelled(&w,s+1));
  for(unsigned i=0;i<19;i++)assert(!w92_observe(&w,15,t+=1000));
  w92_progress(&w,s+1,15,t);assert(!w92_observe(&w,15,t+=1000));
  assert(!w92_observe(&w,23,t+=1000));assert(!w92_cancelled(&w,s+1));
  w92_disarm(&w,s+1);assert(!w92_observe(&w,15,t+=30000));
  for(unsigned f=0;f<64;f++){unsigned r=w92_recover(f&1,f&2,f&4,f&8,f&16,f&32);assert(r==((f&62)==62?((f&1)?W92_REBUILD:W92_OFF):W92_HOLD));}
 }
 puts("MANAGED92_WATCHDOG_PASS 100000 fault sequences + 6400000 retirement proof combinations");
}
