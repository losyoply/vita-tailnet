#ifndef VT_LOCAL_IDENTITY_H
#define VT_LOCAL_IDENTITY_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
/* VLI1 format shared by the existing foreground control client. */
static inline int vi_node(const uint8_t *b,size_t n,uint8_t out[32]){
 memset(out,0,32);if(n!=132||memcmp(b,"VLI1",4))return 0;
 for(unsigned i=0;i<4;i++){unsigned a=0;for(unsigned j=0;j<32;j++)a|=b[4+32*i+j];if(!a)return 0;for(unsigned j=0;j<i;j++)if(!memcmp(b+4+32*i,b+4+32*j,32))return 0;}
 memcpy(out,b+36,32);return 1;
}
#endif
