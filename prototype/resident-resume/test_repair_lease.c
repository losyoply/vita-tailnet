#include <assert.h>
#include <stdio.h>
#include "repair_lease.h"
int main(void){
 for(unsigned i=0;i<100000;i++){
  uint32_t w=4*i+6,m=rl_word(w,RL_IDLE);
  assert(rl_move(&m,w,RL_IDLE,RL_OFFERED));assert(rl_move(&m,w,RL_OFFERED,RL_CLAIMED));
  assert(!rl_move(&m,w,RL_OFFERED,RL_CLAIMED));assert(rl_valid(&m,w,w,1,1,0));
  assert(!rl_valid(&m,w,w+4,1,1,0));assert(!rl_valid(&m,w,w,0,1,0));assert(!rl_valid(&m,w,w,1,0,0));assert(!rl_valid(&m,w,w,1,1,1));
  assert(!rl_move(&m,w,RL_OFFERED,RL_REVOKED));assert(rl_move(&m,w,RL_CLAIMED,RL_DONE));
  assert(!rl_valid(&m,w,w,1,1,0));assert(rl_move(&m,w,RL_DONE,RL_CHECKING));assert(rl_move(&m,w,RL_CHECKING,RL_VERIFIED));
  m=rl_word(w,RL_OFFERED);assert(rl_move(&m,w,RL_OFFERED,RL_REVOKED));assert(!rl_move(&m,w,RL_OFFERED,RL_CLAIMED));
 }
 puts("REPAIR_LEASE_PASS 100000 wake generations; stop and second wake revoke write authority");
}
