#ifndef VT_SESSION_H
#define VT_SESSION_H
#include <stdint.h>
#include <errno.h>
/* One resident interface, one exclusive session. A terminal result is
 * not permission to rearm; the native queue/worker proof is separate.
 * Admission is atomic; session metadata is owned by the admitted caller
 * and published to the worker before its start. */
enum {VS_NEW,VS_STARTING,VS_ACTIVE,VS_RETIRING,VS_RETAINED,VS_REUSABLE,VS_QUARANTINED};
enum {VS_ROUTE=1u,VS_IDLE=2u,VS_IPC=4u,VS_PIN=8u,VS_LOG=16u,VS_NATIVE_DRAIN=32u,VS_WORKER_END=64u,VS_ALL=127u};
typedef struct {uint32_t state,proof;uint64_t owner,generation;} VSession;
static inline unsigned vs_state(const VSession *s){return __atomic_load_n(&s->state,__ATOMIC_ACQUIRE);}
static inline int vs_claim(VSession *s,uint64_t owner,uint64_t generation){if(!owner||!generation)return EINVAL;unsigned old=vs_state(s);if(old!=VS_NEW&&old!=VS_REUSABLE)return EBUSY;unsigned want=old;if(!__atomic_compare_exchange_n(&s->state,&want,VS_STARTING,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return EBUSY;if(old==VS_REUSABLE&&owner==s->owner){__atomic_store_n(&s->state,VS_QUARANTINED,__ATOMIC_RELEASE);return ESTALE;}s->owner=owner;s->generation=generation;s->proof=0;return 0;}
static inline int vs_active(VSession *s){unsigned want=VS_STARTING;return __atomic_compare_exchange_n(&s->state,&want,VS_ACTIVE,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)?0:ESTALE;}
static inline int vs_retiring(VSession *s){unsigned want=vs_state(s);if(want!=VS_STARTING&&want!=VS_ACTIVE)return ESTALE;return __atomic_compare_exchange_n(&s->state,&want,VS_RETIRING,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)?0:ESTALE;}
/* Called only by the sole worker after all data admissions have stopped.
 * User readback alone cannot certify the native queue or thread end. */
static inline int vs_finish(VSession *s,uint64_t owner,unsigned proof,int uncertain){if(vs_state(s)!=VS_RETIRING||owner!=s->owner||(proof&~VS_ALL))return ESTALE;s->proof=proof;unsigned state=uncertain?VS_QUARANTINED:proof==VS_ALL?VS_REUSABLE:VS_RETAINED;__atomic_store_n(&s->state,state,__ATOMIC_RELEASE);return 0;}
#endif
