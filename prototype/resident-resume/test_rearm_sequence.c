#include <assert.h>
#include <stdio.h>
#include "rearm_sequence.h"
int main(void){
 assert(rs_flags(0x8802,0x8802)==RS_DOWN);
 assert(rs_flags(0x8802,0x8803)==RS_UP_PENDING);
 assert(rs_flags(0x8802,0x8843)==RS_RUNNING);
 assert(rs_flags(0x8802,0x8c43)==RS_UP_PENDING);
 assert(rs_flags(0x8802,0x8842)==RS_UNKNOWN);
 assert(rs_flags(0x8802,0x18002)==RS_UNKNOWN);
 for(unsigned f=0;f<65536;f++)for(unsigned m=0;m<16;m++){
  unsigned s=rs_flags(0x8802,f),a=rs_action(s,m&1,m&2,m&4,m&8);
  if(m!=15||s==RS_UNKNOWN)assert(a==RS_DENY);
  else if(s==RS_DOWN)assert(a==RS_ENABLE);
  else if(s==RS_UP_PENDING)assert(a==RS_WAIT);
  else assert(a==RS_ROUTES&&(f&0x441u)==0x41u);
 }
 puts("REARM_SEQUENCE_PASS: 1048576 flag/gate combinations");return 0;
}
