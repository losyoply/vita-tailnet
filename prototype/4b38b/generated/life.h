#ifndef VT_MULTI_LIFE_H
#define VT_MULTI_LIFE_H
#include "channel.h"
/* One-shot owner binding. Only the trusted kernel worker may arm with a
 * verified route plan and scheduler. All operations serialized by one
 * external mutex, except ml_event and ml_stopped (atomic flag reads). */
enum { ML_TTL=240000, ML_FRESH=0, ML_ARMED=1, ML_BOUND=2, ML_DEAD=3 };
typedef struct {uint32_t abi,size;uint8_t nonce[16];uint64_t lease,epoch,owner;uint32_t count,reserved;uint8_t key[MP_PEERS][32];} MLBind;
_Static_assert(sizeof(MLBind)==216,"binding ABI");
typedef struct {Channel channel;GManager *g;const struct vr_plan *r;uint64_t start,last,lease;uint32_t target,stop,thread,state;uint8_t nonce[16];MLBind scratch;} MultiLife;
int ml_arm(MultiLife *,GManager *,const struct vr_plan *,CHIdentity,const uint8_t[16],uint64_t);
int ml_bind(MultiLife *,CHIdentity,void *,size_t,const CHCopy *,uint64_t);
int ml_exchange(MultiLife *,CHIdentity,void *,size_t,const CHCopy *,uint64_t);
int ml_owner_close(MultiLife *,CHIdentity,uint64_t);
int ml_poll(MultiLife *,CHIdentity,uint64_t);
int ml_step(MultiLife *,CHIdentity,uint64_t);
int ml_offer(MultiLife *,CHIdentity,const uint8_t *,size_t,uint64_t);
int ml_native(MultiLife *,CHIdentity,uint32_t,GEvent *,uint64_t);
void ml_event(MultiLife *,uint32_t);
int ml_stopped(const MultiLife *);
void ml_kill(MultiLife *);
#endif
