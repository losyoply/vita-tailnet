#include <assert.h>
#include <stdio.h>
#include "probe.h"
int main(void){
 uint32_t early=np_event(0,0,0x100u);
 assert(!np_real_wake(0,np_event(early,1,NP_RESUME)));
 uint32_t sleep=np_event(early,0,NP_COMMIT);
 uint32_t wake=np_event(sleep,1,NP_RESUME);
 assert(np_real_wake(0,wake));
 assert(np_event(wake,1,NP_RESUME)==wake);
 NativeSleepProbe p={.event=wake,.verified_event=wake,.before_rounds=6,.ready=1,.identity=1,.alias=1,.flags_known=1,.flags=0x8802};
 assert(np_decide(&p)==NP_RAISE_UP);
 p.up_attempted=1;assert(np_decide(&p)==NP_WAIT);
 p.flags=0x8803;assert(np_decide(&p)==NP_LINK_UP);
 p.link_attempted=1;assert(np_decide(&p)==NP_WAIT);
 p.flags=0x8843;p.route_exact=1;p.socket_fresh=1;assert(np_decide(&p)==NP_RUN_ROUNDS);
 p.flags=0x8c43;assert(np_decide(&p)==NP_WAIT);
 p.flags=0x8843;p.identity=0;assert(np_decide(&p)==NP_DENY);p.identity=1;
 p.alias=0;assert(np_decide(&p)==NP_DENY);p.alias=1;
 p.socket_fresh=0;assert(np_decide(&p)==NP_WAIT);p.socket_fresh=1;
 p.event=np_event(wake,0,NP_COMMIT);assert(np_decide(&p)==NP_WAIT);
 p.event=np_event(p.event,1,NP_RESUME);assert(np_decide(&p)==NP_WAIT);
 /* Exhaust the low 16-bit flags, proving no admission without required
  * attach bits, administrative/link state, or exact evidence. */
 p.verified_event=p.event;
 unsigned allowed=0;for(unsigned f=0;f<65536;f++){
  p.flags=f;unsigned d=np_decide(&p);
  if(d==NP_RUN_ROUNDS){assert((f&0x8843u)==0x8843u&&!(f&0x400u));allowed++;}
 }
 assert(allowed==1024);
 puts("NATIVE_SLEEP_POLICY_PASS: 65536 flags, committed wake, stale epoch, ownership, socket, link");
 return 0;
}
