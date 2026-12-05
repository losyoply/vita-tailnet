#ifndef VT_REPAIR_LEASE_H
#define VT_REPAIR_LEASE_H
#include <stdint.h>
/* One owner, one wake. The producer cannot retire while a claimed
 * repair is outstanding. A revoked lease never authorizes a write. */
enum { RL_IDLE,RL_OFFERED,RL_CLAIMED,RL_DONE,RL_CHECKING,RL_VERIFIED,RL_FAILED,RL_REVOKED };
static inline uint32_t rl_word(uint32_t wake,unsigned state){return (wake&~3u)*2u+state;}
static inline uint32_t rl_load(uint32_t *p){return __atomic_load_n(p,__ATOMIC_ACQUIRE);}
static inline int rl_move(uint32_t *p,uint32_t wake,unsigned from,unsigned to){uint32_t a=rl_word(wake,from);return __atomic_compare_exchange_n(p,&a,rl_word(wake,to),0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);}
static inline int rl_valid(uint32_t *p,uint32_t wake,uint32_t current,int ready,int same_owner,int stop){return wake<=0x7ffffffau&&(wake&3u)==2u&&wake==current&&ready&&same_owner&&!stop&&rl_load(p)==rl_word(wake,RL_CLAIMED);}
#endif
