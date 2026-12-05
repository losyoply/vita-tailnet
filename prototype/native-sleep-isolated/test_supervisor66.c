#include <assert.h>
#include <stdio.h>
#include "supervisor66.h"
int main(void){
 for(unsigned i=0;i<100000;i++){
  BG66 s={.session=1};unsigned gen=8+16*i;
  assert(bg66_io(&s,0,0,1,0));assert(!bg66_park(&s,5,1));assert(!bg66_park(&s,6,0));assert(bg66_park(&s,6,1));
  assert(!bg66_io(&s,0,0,1,0));assert(!bg66_ready(&s,gen|2,6,0));assert(!bg66_ready(&s,gen|6,0,0));assert(!bg66_ready(&s,gen|6,6,1));
  assert(!bg66_commit(&s,gen|6,6,0,0,1));assert(!bg66_commit(&s,gen|6,6,0,1,0));assert(bg66_commit(&s,gen|6,6,0,1,1));
  assert(!bg66_io(&s,gen|6,6,1,0));assert(bg66_io(&s,gen|6,6,2,0));assert(!bg66_io(&s,gen|6,6,2,1));
  assert(bg66_park(&s,12,1));assert(!bg66_commit(&s,gen|6,6,0,1,1));assert(!bg66_commit(&s,(gen+8)|6,6,0,1,1));assert(bg66_commit(&s,(gen+8)|6,10,0,1,1));
  assert(bg66_io(&s,(gen+8)|6,10,3,0));assert(!bg66_io(&s,(gen+8)|6,10,2,0));assert(!bg66_park(&s,18,1));
 }
 puts("SUPERVISOR66_PASS 100000 two-wake cycles, stale session/stop/incomplete proof denied");return 0;
}
