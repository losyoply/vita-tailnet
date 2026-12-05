#ifndef VT_RESUME_PROBE_BARRIER_H
#define VT_RESUME_PROBE_BARRIER_H
#include <stdint.h>
/* One generation, one worker request, one child claim. A busy request
 * cannot be revoked while the child may still own the scratch buffer. */
enum { PB_IDLE, PB_POSTED, PB_BUSY, PB_DONE, PB_CANCELLED };
static inline uint32_t pb_word(uint32_t event,unsigned state){return ((event>>2)<<3)|state;}
static inline unsigned pb_state(uint32_t w){return w&7u;}
static inline uint32_t pb_load(const uint32_t *p){return __atomic_load_n(p,__ATOMIC_ACQUIRE);}
static inline int pb_move(uint32_t *p,uint32_t event,unsigned from,unsigned to){
 uint32_t expected=pb_word(event,from);
 return __atomic_compare_exchange_n(p,&expected,pb_word(event,to),0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
}
static inline int pb_post(uint32_t *p,uint32_t event){
 if((event&3u)!=2u)return 0;
 uint32_t old=pb_load(p);
 if(pb_state(old)==PB_BUSY||pb_state(old)==PB_POSTED||(old>>3)>=(event>>2))return 0;
 return __atomic_compare_exchange_n(p,&old,pb_word(event,PB_POSTED),0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
}
#endif
