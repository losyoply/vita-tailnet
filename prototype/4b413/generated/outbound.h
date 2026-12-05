#ifndef VT_OUTBOUND_H
#define VT_OUTBOUND_H
/* Local-origin flow tracking. Destination-side ACL remains enforced
 * by the receiving Tailnet node. No new route or peer is authorized.
 * Separate TCP/UDP caches are cleared on policy change, sleep and stop. */
#include <stdint.h>
#define OF_TCP_COUNT 64u
#define OF_TCP_TTL 86400000000000ULL
struct of_tcp {uint64_t seen;uint16_t local,remote;unsigned state;};
static inline int of_live(const struct of_tcp *e,uint64_t now){
 return e->state&&now>=e->seen&&now-e->seen<OF_TCP_TTL;
}
static inline struct of_tcp *of_slot(struct of_tcp *t,uint16_t l,uint16_t r,uint64_t now){
 struct of_tcp *free_slot=0;
 for(unsigned i=0;i<OF_TCP_COUNT;i++){
  if(of_live(t+i,now)){if(t[i].local==l&&t[i].remote==r)return t+i;}
  else if(!free_slot)free_slot=t+i;
 }
 return free_slot;
}
static inline int of_syn(unsigned flags){return (flags&0x17u)==2u;}
static inline int of_can_send(struct of_tcp *t,uint16_t l,uint16_t r,unsigned flags,uint64_t now){
 return !of_syn(flags)||of_slot(t,l,r,now)!=0;
}
static inline void of_sent(struct of_tcp *t,uint16_t l,uint16_t r,unsigned flags,uint64_t now){
 struct of_tcp *e=of_slot(t,l,r,now);
 if(!e)return;
 int matching=of_live(e,now)&&e->local==l&&e->remote==r;
 if(of_syn(flags)){*e=(struct of_tcp){now,l,r,1};}
 else if(matching){if(flags&4u)e->state=0;else e->seen=now;}
}
static inline struct of_tcp *of_reply(struct of_tcp *t,uint16_t l,uint16_t r,unsigned flags,uint64_t now){
 for(unsigned i=0;i<OF_TCP_COUNT;i++){
  struct of_tcp *e=t+i;
  if(!of_live(e,now)||e->local!=l||e->remote!=r)continue;
  /* No unrelated inbound SYN; opening response is SYN+ACK or RST+ACK.
   * Subsequent ACK/RST traffic belongs to the native TCP stack. */
  if((flags&2u)&&!(flags&16u))return 0;
  if(e->state==1&&((flags&0x17u)!=0x12u)&&((flags&0x17u)!=0x14u))return 0;
  return (flags&(16u|4u))?e:0;
 }
 return 0;
}
static inline void of_received(struct of_tcp *e,unsigned flags,uint64_t now){
 if(!e)return;
 if(flags&4u)e->state=0;else{e->state=2;e->seen=now;}
}
#endif
