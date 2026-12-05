#ifndef VT_ROUTE_READ_H
#define VT_ROUTE_READ_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#define RH 76u
#define RCAP 1024u
static inline unsigned le16(const uint8_t *p){return p[0]|((unsigned)p[1]<<8);}
static inline uint32_t le32(const uint8_t *p){return le16(p)|((uint32_t)le16(p+2)<<16);}
static inline void put32(uint8_t *p,uint32_t x){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(x>>(8*i));}
/* Only RTM_GET, for loopback or exact default; no route mutation builders. */
static inline unsigned request(uint8_t *p,unsigned loop,uint32_t seq){unsigned len=RH+16+(loop?0:16);memset(p,0,len);p[0]=(uint8_t)len;p[2]=3;p[3]=4;put32(p+8,1);put32(p+12,0x31|(loop?0:4));put32(p+20,seq);p[RH]=16;p[RH+1]=2;if(loop){p[RH+4]=127;p[RH+7]=1;}else{p[RH+16]=16;p[RH+17]=2;}return len;}
typedef struct {unsigned index,link_index,name_match,flags;uint32_t pid;} RouteObs;
static inline int parse_reply(const uint8_t *p,size_t n,uint32_t seq,const char *name,RouteObs *out){
 if(n<RH||n>RCAP||le16(p)!=n||p[2]!=3||p[3]!=4||le32(p+20)!=seq)return 0;
 if(le32(p+24))return -1;
 uint32_t bits=le32(p+12);if(bits&~0xffu)return -2;
 RouteObs r={0};r.index=le16(p+4);r.flags=le32(p+8);r.pid=le32(p+16);size_t pos=RH;
 for(unsigned bit=0;bit<8;bit++)if(bits&(1u<<bit)){if(n-pos<2)return -2;const uint8_t *s=p+pos;unsigned len=s[0],step=len?(len+3u)&~3u:4u;if(step>n-pos||(len&&len<2))return -2;
  if(bit==4&&len>=8&&s[1]==18){unsigned nl=s[5],al=s[6],sl=s[7];if(8u+nl+al+sl>len)return -2;r.link_index=le16(s+2);r.name_match=nl==strlen(name)&&!memcmp(s+8,name,nl);}
  pos+=step;}
 if(pos!=n)return -2;
 *out=r;return 1;
}
static inline int corroborated(const RouteObs *a,const RouteObs *b){return a->index&&a->name_match&&b->name_match&&a->index==a->link_index&&a->index==b->index&&b->index==b->link_index&&a->pid==b->pid;}
#endif
