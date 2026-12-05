#ifndef VT_LOCAL_WIRE_H
#define VT_LOCAL_WIRE_H
#include <stdint.h>
#include <string.h>
#define LOCAL_IP 0xC612E601u
#define PEER_IP 0xC612E602u
#define TEST_NET 0xC612E600u
#define TEST_MASK 0xFFFFFFFCu
#define LOCAL_PORT 48241u
#define PEER_PORT 48242u
#define FRAME_SIZE 64u
#define BODY_SIZE 22u
static const uint8_t local_mac[6]={2,0x56,0x54,0x91,1,1},peer_mac[6]={2,0x56,0x54,0x91,2,1};
static inline unsigned be16(const uint8_t *p){return (unsigned)p[0]<<8|p[1];}
static inline uint32_t be32(const uint8_t *p){return (uint32_t)be16(p)<<16|be16(p+2);}
static inline void w16(uint8_t *p,unsigned v){p[0]=v>>8;p[1]=v;}
static inline void w32(uint8_t *p,uint32_t v){w16(p,v>>16);w16(p+2,v);}
static inline uint8_t test_byte(unsigned i,unsigned dir){return (uint8_t)(0x42+i*17+dir*71);}
static inline void body(uint8_t *p,unsigned dir){for(unsigned i=0;i<BODY_SIZE;i++)p[i]=test_byte(i,dir);}
static inline int body_ok(const uint8_t *p,unsigned dir){for(unsigned i=0;i<BODY_SIZE;i++)if(p[i]!=test_byte(i,dir))return 0;return 1;}
static inline unsigned ip_checksum(const uint8_t *p,unsigned n){unsigned sum=0;for(unsigned i=0;i<n;i+=2)sum+=be16(p+i);while(sum>>16)sum=(sum&65535)+(sum>>16);return (~sum)&65535;}
static inline void udp_frame(uint8_t *f){memset(f,0,FRAME_SIZE);memcpy(f,local_mac,6);memcpy(f+6,peer_mac,6);w16(f+12,0x0800);uint8_t *ip=f+14;ip[0]=0x45;w16(ip+2,50);ip[8]=64;ip[9]=17;w32(ip+12,PEER_IP);w32(ip+16,LOCAL_IP);w16(ip+10,ip_checksum(ip,20));w16(ip+20,PEER_PORT);w16(ip+22,LOCAL_PORT);w16(ip+24,30);body(ip+28,0);}
static inline void arp_reply(uint8_t *f){memset(f,0,FRAME_SIZE);memcpy(f,local_mac,6);memcpy(f+6,peer_mac,6);w16(f+12,0x0806);uint8_t *a=f+14;w16(a,1);w16(a+2,0x0800);a[4]=6;a[5]=4;w16(a+6,2);memcpy(a+8,peer_mac,6);w32(a+14,PEER_IP);memcpy(a+18,local_mac,6);w32(a+24,LOCAL_IP);}
static inline int arp_request(const uint8_t *f,unsigned n){if(n<42||be16(f+12)!=0x0806||memcmp(f+6,local_mac,6))return 0;const uint8_t *a=f+14;return be16(a)==1&&be16(a+2)==0x0800&&a[4]==6&&a[5]==4&&be16(a+6)==1&&!memcmp(a+8,local_mac,6)&&be32(a+14)==LOCAL_IP&&be32(a+24)==PEER_IP;}
static inline int udp_out(const uint8_t *f,unsigned n){if(n<64||be16(f+12)!=0x0800||memcmp(f,peer_mac,6)||memcmp(f+6,local_mac,6))return 0;const uint8_t *ip=f+14;return ip[0]==0x45&&be16(ip+2)==50&&(be16(ip+6)&0x3fff)==0&&ip[9]==17&&be32(ip+12)==LOCAL_IP&&be32(ip+16)==PEER_IP&&be16(ip+20)==LOCAL_PORT&&be16(ip+22)==PEER_PORT&&be16(ip+24)==30&&body_ok(ip+28,1);}
#endif
