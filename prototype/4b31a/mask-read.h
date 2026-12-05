#ifndef VT41_MASK_READ_H
#define VT41_MASK_READ_H
#include <stdint.h>
#include <stddef.h>
/* Hardware run2b: SIOCGIFNETMASK returned 08 02 00 00 ff ff ff f8
 * in a zero-initialized 16-byte sockaddr buffer. Read exactly the IPv4
 * bytes within the declared extent. Keep the former full-length case.
 * The caller still compares the exact configured mask. */
static inline int mask_read(const uint8_t *p,size_t n,uint32_t *out){
 if(!out)return 0;
 *out=0;
 if(!p||n!=16)return 0;
 if(!((p[0]==8&&p[1]==2)||(p[0]==16&&(p[1]==0||p[1]==2))))return 0;
 if(p[0]==8)for(unsigned i=8;i<16;i++)if(p[i])return 0;
 *out=((uint32_t)p[4]<<24)|((uint32_t)p[5]<<16)|((uint32_t)p[6]<<8)|p[7];
 return 1;
}
#endif
