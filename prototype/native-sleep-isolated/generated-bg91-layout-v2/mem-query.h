#ifndef VT_MEM_QUERY_H
#define VT_MEM_QUERY_H
#include <stdint.h>
#include "alloc-contract.h"
/* A mapped memblock is NOT proof of a heap object's extent. */
static inline int span_ok(uintptr_t addr,uint32_t n){return addr&&!(addr&3u)&&n&&addr<=UINTPTR_MAX-(n-1u);}
static inline int within_block(uintptr_t addr,uint32_t n,uintptr_t base,uint32_t size){return span_ok(addr,n)&&base&&size&&base<=UINTPTR_MAX-(size-1u)&&addr>=base&&addr-base<size&&n<=size-(addr-base);}
typedef int (*opaque_query_fn)(void *,void *);
/* Release exactly once even when a query rejects the handle or its metadata. */
static inline int query_roundtrip(void *d,packet_alloc_fn alloc,packet_free_fn release,unsigned size_slot,opaque_query_fn observe,void *context,int permitted){
 uint32_t len=alloc_size(size_slot);if(!permitted||!d||!alloc||!release||!observe||!len)return -1;
 void *p=alloc(d,len,4);if(!p)return 0;
 int r=observe(context,p);release(d,p);return r==1?1:-2;
}
#endif
