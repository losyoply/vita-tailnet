#ifndef VT_GENERAL_PACKET_H
#define VT_GENERAL_PACKET_H
#include "../4b2ff/tcp-frame.h"
/* Host experiment: IPv4 without options/fragments, TCP and UDP. UDP zero
 * checksum is legal for IPv4; nonzero UDP and every TCP checksum verified.
 * No checksum rewriting, forwarding, wildcard policy or connection tracking. */
typedef struct {uint32_t src,dst;uint16_t sp,dp;uint8_t protocol;} GPacket;
static inline int gp_parse(const uint8_t *p,size_t n,GPacket *out){
 if(!p||!out||n<28||n>TF_MTU||p[0]!=0x45||tf_u16(p+2)!=n||!p[8]||(tf_u16(p+6)&0xbfff)||!tf_sum_ok(tf_sum(p,20,0)))return 0;
 const uint8_t *t=p+20;size_t z=n-20;unsigned sp=tf_u16(t),dp=tf_u16(t+2);if(!sp||!dp)return 0;
 if(p[9]==6){if(z<20)return 0;unsigned h=(t[12]>>4)*4u;if(h<20||h>z||!tf_sum_ok(tf_sum(t,z,tf_sum(p+12,8,6u+z))))return 0;}
 else if(p[9]==17){if(tf_u16(t+4)!=z||(tf_u16(t+6)&&!tf_sum_ok(tf_sum(t,z,tf_sum(p+12,8,17u+z)))))return 0;}
 else return 0;
 *out=(GPacket){tf_u32(p+12),tf_u32(p+16),sp,dp,p[9]};return 1;
}
#endif
