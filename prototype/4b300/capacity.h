#ifndef VT_TCP_CAPACITY_H
#define VT_TCP_CAPACITY_H
#include "../4b2ff/tcp-frame.h"
/* Caller proves and retains allocator ownership, mapping and locks for the
 * ENTIRE rounded capacity before entering. This helper cannot establish
 * object extent or ownership by itself. Logical length is never rounded. */
static inline int tc_write(volatile uint8_t *d,unsigned cap,const uint8_t *f,unsigned len){
 if(!d||!f||!cap||tf_capacity(len)!=cap)return 0;
 for(unsigned i=0;i<cap;i++)d[i]=i<len?f[i]:0;
 return 1;
}
static inline int tc_verify(const volatile uint8_t *d,unsigned cap,const uint8_t *f,unsigned len){
 if(!d||!f||!cap||tf_capacity(len)!=cap)return 0;
 for(unsigned i=0;i<cap;i++)if(d[i]!=(i<len?f[i]:0))return 0;
 return 1;
}
#endif
