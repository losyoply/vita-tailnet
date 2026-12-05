#ifndef VT_UDP_REPLY_H
#define VT_UDP_REPLY_H
/* Single verified peer; only exact reverse UDP tuple, never wildcard.
 * Monotonic nanoseconds, 30 seconds from last accepted inbound request.
 * Full table fails closed, no eviction of live entries. */
#define UR_COUNT 16u
#define UR_TTL 30000000000ULL
struct ur_entry {uint64_t seen;uint16_t local,remote;unsigned used;};
static inline int ur_live(const struct ur_entry *e,uint64_t now){return e->used&&now>=e->seen&&now-e->seen<UR_TTL;}
static inline int ur_allow(const struct ur_entry *t,uint16_t local,uint16_t remote,uint64_t now){for(unsigned i=0;i<UR_COUNT;i++)if(ur_live(&t[i],now)&&t[i].local==local&&t[i].remote==remote)return 1;return 0;}
static inline int ur_add(struct ur_entry *t,uint16_t local,uint16_t remote,uint64_t now){
 unsigned free_slot=UR_COUNT;if(!local||!remote)return 0;
 for(unsigned i=0;i<UR_COUNT;i++){if(!ur_live(&t[i],now)){if(free_slot==UR_COUNT)free_slot=i;continue;}if(t[i].local==local&&t[i].remote==remote){t[i].seen=now;return 1;}}
 if(free_slot==UR_COUNT)return 0;
 t[free_slot]=(struct ur_entry){now,local,remote,1};return 1;
}
#endif
