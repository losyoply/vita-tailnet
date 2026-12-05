#ifndef VT_ALLOC_CONTRACT_H
#define VT_ALLOC_CONTRACT_H
#include <stdint.h>
typedef void *(*packet_alloc_fn)(void *,uint32_t,uint32_t);
typedef void (*packet_free_fn)(void *,void *);
#define ALLOC_SIZES 6u
#define ALLOC_ROUNDS 8u
#define ALLOC_TOTAL (ALLOC_SIZES*ALLOC_ROUNDS)
static inline uint32_t alloc_size(unsigned i){static const uint16_t sizes[]={64,128,256,512,1024,1434};return i<ALLOC_SIZES?sizes[i]:0;}
/* One opaque handle from the allocator; never inspect, publish or retain it. */
static inline int alloc_roundtrip(void *d,packet_alloc_fn alloc,packet_free_fn release,int permitted,unsigned size_slot){
 uint32_t len=alloc_size(size_slot);if(!d||!alloc||!release||!permitted||!len)return -1;
 void *pkt=alloc(d,len,4);if(!pkt)return 0;
 release(d,pkt);return 1;
}
#endif
