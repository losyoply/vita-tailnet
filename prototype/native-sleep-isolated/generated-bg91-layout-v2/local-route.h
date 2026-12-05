#ifndef VT_LOCAL_ROUTE_H
#define VT_LOCAL_ROUTE_H
#include "route-read.h"
#include "local-wire.h"
/* RTM_GET only: require actual route key/mask, not merely interface index. */
static inline int route_scope(const uint8_t *p,size_t n,int connected){
 if(n<RH||n>RCAP||le16(p)!=n||p[2]!=3||p[3]!=4||le32(p+24))return 0;
 unsigned bits=le32(p+12);if(bits&~255u)return 0;
 unsigned flags=le32(p+8);if(!(flags&1)||(flags&2)!=(connected?0u:2u))return 0;
 size_t pos=RH;uint32_t dst=0,mask=0;unsigned seen=0;
 for(unsigned i=0;i<8;i++)if(bits&(1u<<i)){
  if(n-pos<2)return 0;
  const uint8_t *a=p+pos;unsigned len=a[0],step=len?(len+3u)&~3u:4u;
  if(step>n-pos||(len&&len<2))return 0;
  if(i==0){if(len<8||a[1]!=2)return 0;dst=be32(a+4);seen|=1;}
  if(i==2){if(len&&a[1]!=0&&a[1]!=2)return 0;for(unsigned j=0;j<4;j++)if(j+4<len)mask|=(uint32_t)a[j+4]<<(24-8*j);seen|=2;}
  pos+=step;
 }
 return pos==n&&seen==3&&dst==(connected?TEST_NET:0)&&mask==(connected?TEST_MASK:0);
}
#endif
