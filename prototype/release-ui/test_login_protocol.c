#include "login-protocol.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 VLoginStatus s={.session=1,.seq=1,.stamp=100,.phase=VL_WAIT};vl_seal(&s);assert(vl_valid(&s,1,0,101));
 assert(!vl_valid(&s,2,0,101));assert(!vl_valid(&s,1,1,101));
 assert(!vl_valid(&s,1,0,99)&&!vl_valid(&s,1,0,5000101));
 s.phase=VL_QR;s.seq=2;s.side=33;s.qr[0]=1;strcpy(s.url,"https://login.tailscale.com/a/Example123");vl_seal(&s);assert(vl_valid(&s,1,1,101)&&vl_pixel(&s,0,0)&&!vl_pixel(&s,1,0)&&!vl_pixel(&s,33,0));
 s.qr[0]^=1;assert(!vl_valid(&s,1,1,101));
 s.side=58;vl_seal(&s);assert(!vl_valid(&s,1,1,101));
 s.side=33;s.qr[VT_LOGIN_QR_BYTES-1]=1;vl_seal(&s);assert(!vl_valid(&s,1,1,101));
 memset(s.qr,0,sizeof s.qr);memset(s.url,0,sizeof s.url);s.phase=VL_AUTHORIZED;s.side=0;s.seq=3;vl_seal(&s);assert(vl_valid(&s,1,2,101));s.qr[0]=1;vl_seal(&s);assert(!vl_valid(&s,1,2,101));
 VLoginCommand c={.session=7,.seq=1,.stamp=100,.ticket=2,.action=VLC_ENROLL};vl_command_seal(&c);assert(vl_initial(&c,2,101)&&!vl_initial(&c,3,101));VLoginCommand next=c;next.seq++;next.action=VLC_CANCEL;vl_command_seal(&next);assert(vl_next(&next,&c,101)&&!vl_next(&next,&next,101));
 puts("LOGIN_PROTOCOL_PASS: normal, session, replay, expiry, QR, CRC, bounds, padding, terminal state");return 0;
}
