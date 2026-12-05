#ifndef VT_LIFECYCLE_EVENTS_H
#define VT_LIFECYCLE_EVENTS_H
#include <stdint.h>
/* Event callbacks only publish numeric observations. They never authorize
 * recovery or perform network IO. Preserve first occurrence per class. */
enum { LC_CREATE, LC_KILL, LC_EXIT, LC_STOP, LC_START, LC_COUNT };
typedef struct { uint32_t first[LC_COUNT], wake[LC_COUNT], at[LC_COUNT]; } LifeEvents;
static inline void lc_record(LifeEvents *l,unsigned kind,uint32_t wake,uint32_t at){
 if(kind>=LC_COUNT)return;
 uint32_t expected=0;
 if(!__atomic_compare_exchange_n(&l->first[kind],&expected,1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
 l->wake[kind]=wake;l->at[kind]=at;
 __atomic_store_n(&l->first[kind],2,__ATOMIC_RELEASE);
}
static inline uint32_t lc_read(const LifeEvents *l,unsigned kind,unsigned field){
 if(kind>=LC_COUNT||__atomic_load_n(&l->first[kind],__ATOMIC_ACQUIRE)!=2)return 0;
 return field==0?1:field==1?l->wake[kind]:field==2?l->at[kind]:0;
}
#endif
