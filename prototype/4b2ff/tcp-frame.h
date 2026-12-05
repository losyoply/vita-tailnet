#ifndef VT_TCP_FRAME_H
#define VT_TCP_FRAME_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
/* Diagnostic tuple only. Keep native allocation requests on already-tested
 * sizes; the logical Ethernet length is independent of allocated capacity. */
enum { TF_MIN=64, TF_MAX=1434, TF_MTU=1420, TF_BODY=65536 };
static inline unsigned tf_u16(const uint8_t *p){return ((unsigned)p[0]<<8)|p[1];}
static inline uint32_t tf_u32(const uint8_t *p){return ((uint32_t)tf_u16(p)<<16)|tf_u16(p+2);}
static inline unsigned tf_capacity(unsigned n){
 static const unsigned sizes[]={64,128,256,512,1024,1434};
 if(n<TF_MIN||n>TF_MAX)return 0;
 for(unsigned i=0;i<sizeof sizes/sizeof sizes[0];i++)if(n<=sizes[i])return sizes[i];
 return 0;
}
static inline unsigned tf_sum(const uint8_t *p,size_t n,unsigned sum){for(;n>=2;p+=2,n-=2)sum+=tf_u16(p);if(n)sum+=(unsigned)*p<<8;return sum;}
static inline int tf_sum_ok(unsigned sum){while(sum>>16)sum=(sum&65535)+(sum>>16);return sum==65535;}
/* Validate the fixed IPv4/TCP diagnostic tuple and header bounds, not TCP
 * sequence/state (the actual socket stack owns those). Outbound may use HW
 * checksum offload on some platforms; no unverified repair here. */
static inline int tf_frame(const uint8_t *f,size_t n,const uint8_t srcmac[6],const uint8_t dstmac[6],uint32_t src,uint32_t dst,unsigned sp,unsigned dp){
 if(!f||!srcmac||!dstmac||n<54||n>TF_MAX||memcmp(f,dstmac,6)||memcmp(f+6,srcmac,6)||tf_u16(f+12)!=0x0800)return 0;
 const uint8_t *p=f+14;unsigned len=tf_u16(p+2);
 if(p[0]!=0x45||len<40||len>TF_MTU||len>n-14||(len!=n-14&&n>TF_MIN)||!p[8]||p[9]!=6||(tf_u16(p+6)&0xbfff)||tf_u32(p+12)!=src||tf_u32(p+16)!=dst||!tf_sum_ok(tf_sum(p,20,0)))return 0;
 const uint8_t *t=p+20;unsigned h=(t[12]>>4)*4u;
 if(h<20||h>len-20||tf_u16(t)!=sp||tf_u16(t+2)!=dp)return 0;
 return tf_sum_ok(tf_sum(t,len-20,tf_sum(p+12,8,6u+len-20)));
}
static inline uint8_t tf_pattern(unsigned i,int server){return (uint8_t)((i*17u+(i>>8)*37u+(i>>16)*19u+(server?91u:23u))^(i>>4));}
#endif
