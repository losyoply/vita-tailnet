#include <assert.h>
#include <stdio.h>
#include "pause_heartbeat.h"
int main(void){
 for(int i=0;i<100000;i++){
  int owner=4*i+2,next=owner+4;
  assert(ph_result(owner,owner,owner,0)==PH_OK);
  assert(ph_result(owner,owner,owner,ESTALE)==PH_FAIL);
  assert(ph_result(-EAGAIN,-EAGAIN,owner,ESTALE)==PH_PAUSE);
  assert(ph_result(owner,-EAGAIN,owner,ESTALE)==PH_PAUSE);
  assert(ph_result(owner,next,owner,ESTALE)==PH_PAUSE);
  assert(ph_result(owner,next,owner,0)==PH_PAUSE);
  assert(ph_result(next,next,owner,0)==PH_PAUSE);
  assert(ph_result(-ENODEV,-ENODEV,owner,0)==PH_FAIL);
  assert(ph_result(-EACCES,-EACCES,owner,0)==PH_FAIL);
 }
 puts("HEARTBEAT_PAUSE_PASS 100000 event transitions");
}
