#ifndef VT_MULTI_WIRE_H
#define VT_MULTI_WIRE_H
#include "local-wire.h"
#define ROUND_COUNT 12u
#define FRAME_MAX 1434u
#define BODY_MAX (FRAME_MAX-42u)
static inline unsigned round_size(unsigned i){static const unsigned sizes[]={64,128,256,512,1024,1434};return i<ROUND_COUNT?sizes[i%6]:0;}
static inline int test_size(unsigned n){return n==64||n==128||n==256||n==512||n==1024||n==1434;}
static inline uint8_t round_byte(unsigned i,unsigned dir,unsigned seq){return (uint8_t)((0x42u+i*17u+dir*71u+seq*29u)^(i>>4));}
static inline void round_body(uint8_t *p,unsigned n,unsigned dir,unsigned seq){for(unsigned i=0;i<n;i++)p[i]=round_byte(i,dir,seq);}
static inline int round_body_ok(const uint8_t *p,unsigned n,unsigned dir,unsigned seq){for(unsigned i=0;i<n;i++)if(p[i]!=round_byte(i,dir,seq))return 0;return 1;}
static inline int round_frame(uint8_t *f,unsigned n,unsigned seq){
 if(!f||!test_size(n)||round_size(seq)!=n)return 0;
 memset(f,0,n);memcpy(f,local_mac,6);memcpy(f+6,peer_mac,6);w16(f+12,0x0800);
 uint8_t *ip=f+14;ip[0]=0x45;w16(ip+2,n-14);w16(ip+4,seq+1);ip[8]=64;ip[9]=17;w32(ip+12,PEER_IP);w32(ip+16,LOCAL_IP);w16(ip+10,ip_checksum(ip,20));w16(ip+20,PEER_PORT);w16(ip+22,LOCAL_PORT);w16(ip+24,n-34);round_body(ip+28,n-42,0,seq);return 1;
}
static inline int round_out(const uint8_t *f,unsigned n,unsigned seq){
 if(!f||!test_size(n)||round_size(seq)!=n||be16(f+12)!=0x0800||memcmp(f,peer_mac,6)||memcmp(f+6,local_mac,6))return 0;
 const uint8_t *ip=f+14;return ip[0]==0x45&&be16(ip+2)==n-14&&(be16(ip+6)&0x3fff)==0&&ip[9]==17&&be32(ip+12)==LOCAL_IP&&be32(ip+16)==PEER_IP&&be16(ip+20)==LOCAL_PORT&&be16(ip+22)==PEER_PORT&&be16(ip+24)==n-34&&round_body_ok(ip+28,n-42,1,seq);
}
#endif
