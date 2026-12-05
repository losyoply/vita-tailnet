#include <assert.h>
#include <stdio.h>
#include "probe_barrier.h"
int main(void){uint32_t p=0;
 for(unsigned i=1;i<=100000;i++){
  uint32_t w=i*4+2;
  assert(!pb_post(&p,w-1));assert(pb_post(&p,w));assert(!pb_post(&p,w));
  assert(!pb_move(&p,w-4,PB_POSTED,PB_BUSY));
  if(i&1){assert(pb_move(&p,w,PB_POSTED,PB_CANCELLED));assert(!pb_move(&p,w,PB_POSTED,PB_BUSY));}
  else {assert(pb_move(&p,w,PB_POSTED,PB_BUSY));assert(!pb_move(&p,w,PB_POSTED,PB_CANCELLED));assert(!pb_post(&p,w+4));assert(pb_move(&p,w,PB_BUSY,PB_DONE));}
  assert(!pb_post(&p,w));
 }
 puts("PROBE_BARRIER_PASS: 100000 generations; stale, duplicate and busy cancellation rejected");
}
