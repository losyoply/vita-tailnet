#include "login-protocol.h"
#include <assert.h>
#include <stdio.h>
int main(void){VLoginCommand c={.session=5,.seq=1,.stamp=100,.ticket=1,.action=VLC_SIGNOUT};vl_command_seal(&c);
 assert(vl_initial(&c,1,101)&&!vl_initial(&c,2,101));
 VLoginCommand next=c;next.seq=2;next.action=VLC_PROMOTE;vl_command_seal(&next);assert(!vl_next(&next,&c,101));
 VLoginStatus s={.session=5,.seq=1,.stamp=100,.phase=VL_SIGNED_OUT};vl_seal(&s);assert(vl_valid(&s,5,0,101));s.qr[0]=1;vl_seal(&s);assert(!vl_valid(&s,5,0,101));
 puts("SIGNOUT_PROTOCOL_PASS 3 cases");}
