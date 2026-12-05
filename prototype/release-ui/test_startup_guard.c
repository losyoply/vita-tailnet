#include <assert.h>
#include <stdio.h>
#include "startup-guard.h"
int main(void){
 VLoginCommand c={.session=123,.seq=1,.stamp=100,.ticket=1,.action=VLC_OPEN_SERVICE};vl_command_seal(&c);
 VLoginStatus s={.session=123,.seq=2,.stamp=200,.phase=VL_SERVICE};vl_seal(&s);
 assert(vt_startup_pending(&c,&s,LH_CHILD,201));
 assert(vt_startup_pending(&c,&s,LH_CHILD,200+6000000ull));
 assert(vt_startup_pending(&c,&s,LH_CHILD,200+VT_STARTUP_GRACE_US-1));
 assert(!vt_startup_pending(&c,&s,LH_CHILD,200+VT_STARTUP_GRACE_US));
 assert(!vt_startup_pending(&c,&s,LH_IDLE,201));
 assert(!vt_startup_pending(&c,&s,LH_CHILD,199));
 s.session=124;vl_seal(&s);assert(!vt_startup_pending(&c,&s,LH_CHILD,201));
 s.session=123;s.phase=VL_FAILED;vl_seal(&s);assert(!vt_startup_pending(&c,&s,LH_CHILD,201));
 s.phase=VL_SERVICE;vl_seal(&s);s.crc^=1;assert(!vt_startup_pending(&c,&s,LH_CHILD,201));
 vl_seal(&s);c.action=VLC_SIGNOUT;vl_command_seal(&c);assert(!vt_startup_pending(&c,&s,LH_CHILD,201));
 c.action=VLC_OPEN_SERVICE;c.stamp=201;vl_command_seal(&c);assert(!vt_startup_pending(&c,&s,LH_CHILD,202));
 puts("STARTUP_GUARD_PASS 11 cases");return 0;
}
