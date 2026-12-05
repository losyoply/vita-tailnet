#include "managed89-recovery.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 for(unsigned i=0;i<10000;i++){
  M89Wait w={0};
  for(unsigned j=0;j<120;j++)assert(m89_wait(&w,j*1000000ull,1,1,1,0)==M89_WAIT);
  assert(m89_wait(&w,120000000,1,1,1,1)==M89_WAIT);
  assert(m89_wait(&w,120500000,1,1,1,1)==M89_WAIT);
  assert(m89_wait(&w,121000000,1,1,1,0)==M89_WAIT);
  assert(m89_wait(&w,122000000,1,1,1,1)==M89_WAIT);
  assert(m89_wait(&w,122500000,1,1,1,1)==M89_WAIT);
  assert(m89_wait(&w,123000000,1,1,1,1)==M89_READY);
  assert(m89_wait(&w,124000000,0,1,1,1)==M89_BLOCK);
  assert(m89_wait(&w,124000000,1,0,1,1)==M89_BLOCK);
  assert(m89_wait(&w,124000000,1,1,0,1)==M89_BLOCK);
 }
 puts("MANAGED89_WAIT_PASS 10000 cycles: long offline, stable observations, ownership/epoch fencing");
}
