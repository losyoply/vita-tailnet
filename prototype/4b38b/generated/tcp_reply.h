#ifndef VT_TCP_REPLY_H
#define VT_TCP_REPLY_H
/* A peer-local reverse-flow cache, NOT a TCP implementation. The Vita
 * socket stack still validates sequence numbers, ACKs, and connection state.
 * Only an authenticated, policy-allowed opening SYN creates permission.
 * A new outgoing SYN is never treated as a reply. */
#include <stdint.h>
#define TR_COUNT 64u
#define TR_TTL 86400000000000ULL
struct tr_entry {uint64_t seen;uint16_t local,remote;unsigned used;};
static inline int tr_live(const struct tr_entry *e,uint64_t now){return e->used&&now>=e->seen&&now-e->seen<TR_TTL;}
static inline struct tr_entry *tr_find(struct tr_entry *t,uint16_t local,uint16_t remote,uint64_t now){
 for(unsigned i=0;i<TR_COUNT;i++)if(tr_live(t+i,now)&&t[i].local==local&&t[i].remote==remote)return t+i;
 return 0;
}
static inline int tr_in(struct tr_entry *t,uint16_t local,uint16_t remote,unsigned flags,uint64_t now){
 struct tr_entry *e=tr_find(t,local,remote,now);
 if(e){if(flags&4u)e->used=0;else e->seen=now;return 1;}
 if((flags&0x17u)!=2u)return 1; /* no new reverse grant for non-opening segments */
 for(unsigned i=0;i<TR_COUNT;i++)if(!tr_live(t+i,now)){t[i]=(struct tr_entry){now,local,remote,1};return 1;}
 return 0; /* resource exhaustion only affects the new flow */
}
static inline int tr_out(const struct tr_entry *t,uint16_t local,uint16_t remote,unsigned flags,uint64_t now){
 if((flags&2u)&&!(flags&16u))return 0;
 for(unsigned i=0;i<TR_COUNT;i++)if(tr_live(t+i,now)&&t[i].local==local&&t[i].remote==remote)return 1;
 return 0;
}
#endif
