#ifndef VT_EPOCH_GATE_H
#define VT_EPOCH_GATE_H
#include <stdint.h>
/* A resident resource may be reused only after all admitted operations
 * have left and its retirement has succeeded. A call preempted before
 * admission must not migrate to a newly opened generation. */
typedef struct {uint32_t word;} RetireGate;
enum { RG_COUNT=0x7fff, RG_CLOSED=0x8000, RG_SHIFT=16 };
static inline uint32_t rg_word(const RetireGate *g){return __atomic_load_n(&g->word,__ATOMIC_ACQUIRE);}
static inline uint32_t rg_epoch(const RetireGate *g){return rg_word(g)>>RG_SHIFT;}
static inline int rg_enter_at(RetireGate *g,uint32_t epoch){
 uint32_t s=rg_word(g);for(;;){if((s>>RG_SHIFT)!=epoch||(s&RG_CLOSED)||(s&RG_COUNT)==RG_COUNT)return 0;
 if(__atomic_compare_exchange_n(&g->word,&s,s+1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return 1;}
}
static inline int rg_enter(RetireGate *g){return rg_enter_at(g,rg_epoch(g));}
/* A holder prevents epoch advancement. Reject a stale/unbalanced release
 * rather than subtracting from the next generation. */
static inline int rg_leave_at(RetireGate *g,uint32_t epoch){uint32_t s=rg_word(g);for(;;){if((s>>RG_SHIFT)!=epoch||!(s&RG_COUNT))return 0;if(__atomic_compare_exchange_n(&g->word,&s,s-1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return 1;}}
static inline void rg_leave(RetireGate *g){(void)rg_leave_at(g,rg_epoch(g));}
static inline void rg_seal(RetireGate *g){__atomic_fetch_or(&g->word,RG_CLOSED,__ATOMIC_ACQ_REL);}
static inline int rg_drained(const RetireGate *g){return (rg_word(g)&0xffffu)==RG_CLOSED;}
static inline int rg_closed(const RetireGate *g){return (rg_word(g)&RG_CLOSED)!=0;}
/* Only the exclusive lifecycle owner may call after verifying external
 * retirement, including callback unregistration, UID and firmware proofs.
 * No overflow/wrap, no reopening with outstanding references. */
static inline int rg_reopen(RetireGate *g,uint32_t old_epoch){if(old_epoch>=UINT16_MAX)return 0;uint32_t expect=(old_epoch<<RG_SHIFT)|RG_CLOSED;return __atomic_compare_exchange_n(&g->word,&expect,(old_epoch+1u)<<RG_SHIFT,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);}
#endif
