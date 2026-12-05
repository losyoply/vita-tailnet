#ifndef VT_NATIVE_SLEEP_PROBE_H
#define VT_NATIVE_SLEEP_PROBE_H
#include <stdint.h>

/* Independent experiment policy. No Tailnet state, service heartbeat,
 * transport epoch or route mailbox. Power callback only publishes an event;
 * the worker consumes snapshots outside the callback. A single experiment
 * runs six exact local UDP rounds, sleeps, then runs six new rounds. */
enum { NP_IDLE, NP_QUIET, NP_WAKE, NP_INVALID };
#define NP_COMMIT 0x1000u
#define NP_RESUME 0x400000u
#define NP_COMMITTED 4u
/* Low bits: phase and committed; high bits: generation. */
static inline uint32_t np_event(uint32_t old, int resume, unsigned event){
 unsigned phase=old&3u, gen=old>>3;
 if(phase==NP_INVALID)return old;
 if(!resume){
  if(phase!=NP_QUIET){if(gen==0x1fffffffu)return (gen<<3)|NP_INVALID;old=((gen+1u)<<3)|NP_QUIET;}
  return event==NP_COMMIT?old|NP_COMMITTED:old;
 }
 if(event==NP_RESUME&&phase==NP_QUIET)return (old&~3u)|NP_WAKE;
 return old;
}
static inline int np_real_wake(uint32_t base,uint32_t current){
 return (current>>3)>(base>>3)&&(current&3u)==NP_WAKE&&(current&NP_COMMITTED)!=0;
}

enum { NP_DENY, NP_WAIT, NP_RAISE_UP, NP_LINK_UP, NP_RUN_ROUNDS };
/* No direct flag memory writes. The launcher may set administrative UP
 * only for a positively identified retained interface with its exact
 * test alias. The driver may then notify link-up once; it must observe
 * UP|RUNNING and no OACTIVE before a new socket/packet round. */
typedef struct {
 uint32_t base_event,event,verified_event;
 unsigned before_rounds,ready,identity,alias,flags_known,flags;
 unsigned up_attempted,link_attempted,route_exact,socket_fresh;
} NativeSleepProbe;
static inline unsigned np_decide(const NativeSleepProbe *p){
 if(!p||p->before_rounds!=6)return NP_DENY;
 if(!np_real_wake(p->base_event,p->event)||p->verified_event!=p->event||!p->ready)return NP_WAIT;
 if(!p->identity||!p->alias||!p->flags_known||(p->flags&0x8802u)!=0x8802u)return NP_DENY;
 if(!(p->flags&1u))return p->up_attempted?NP_WAIT:NP_RAISE_UP;
 if(!p->link_attempted)return NP_LINK_UP;
 if((p->flags&0x441u)!=0x41u||!p->route_exact||!p->socket_fresh)return NP_WAIT;
 return NP_RUN_ROUNDS;
}
#endif
