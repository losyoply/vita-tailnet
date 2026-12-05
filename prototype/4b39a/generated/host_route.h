#ifndef VT_HOST_ROUTE_H
#define VT_HOST_ROUTE_H
#include "../4b33d/route_preflight.h"
#include "underlay_plan.h"
/* Candidate BSD route message encoding, hardware write ABI not validated.
 * Only an exact selected Tailnet /32 on a separately verified interface. */
enum { HR_ADD=1,HR_DEL=2,HR_STATIC=0x800,HR_MAC_MATCH=0x564d4143u };
static const uint8_t hr_peer_mac[6]={2,0x56,0x54,0x30,2,1};
typedef struct {uint32_t own,peer;unsigned wifi,virt;uint64_t owner;} HRSpec;
static inline int hr_valid(const HRSpec *s){return s&&s->owner&&dr_tail(s->own)&&dr_tail(s->peer)&&s->own!=s->peer&&s->wifi&&s->virt&&s->virt<=65535&&s->virt!=s->wifi;}
static inline void hr_ip(uint8_t *p,uint32_t ip){memset(p,0,16);p[0]=16;p[1]=2;w32(p+4,ip);}
static inline void hr_link(uint8_t *p,unsigned idx){memset(p,0,16);p[0]=14;p[1]=18;p[2]=idx;p[3]=idx>>8;p[5]=6;memcpy(p+8,"other0",6);}
/* Validate the entire sockaddr sequence with the established parser first.
 * For AF_LINK, additionally recognize the precise peer MAC. Never infer
 * neighbour ownership from an index alone. gw is otherwise zero for AF_LINK. */
static inline int hr_parse(const uint8_t *p,size_t n,uint32_t seq,const char *name,Detail *d){
 int rc=detail_parse(p,n,seq,name,d);if(rc!=1||d->gw_family!=18)return rc;
 size_t off=RH;for(unsigned i=0;i<8;i++)if(d->bits&(1u<<i)){
  const uint8_t *a=p+off;unsigned l=a[0];if(i==1&&l>=8&&a[6]==6&&a[7]==0&&8u+a[5]+6u<=l&&!memcmp(a+8+a[5],hr_peer_mac,6))d->gw=HR_MAC_MATCH;
  off+=l?(l+3u)&~3u:4u;
 }
 return rc;
}
static inline void hr_neighbour(uint8_t *p,unsigned idx){memset(p,0,20);p[0]=20;p[1]=18;p[2]=idx;p[3]=idx>>8;p[5]=6;p[6]=6;memcpy(p+8,"other0",6);memcpy(p+14,hr_peer_mac,6);}
static inline unsigned hr_request(const HRSpec *s,unsigned op,uint32_t seq,uint8_t *p,size_t cap){
 const unsigned n=RH+68;if(!hr_valid(s)||!seq||!p||cap<n||(op!=HR_ADD&&op!=HR_DEL))return 0;
 memset(p,0,n);p[0]=n;p[1]=n>>8;p[2]=3;p[3]=op;p[4]=s->virt;p[5]=s->virt>>8;
 put32(p+8,RF_UP|RF_HOST|HR_STATIC|RF_LLINFO);put32(p+12,RD_DST|RD_GW|RD_IFP|RD_IFA);put32(p+20,seq);
 hr_ip(p+RH,s->peer);hr_neighbour(p+RH+16,s->virt);hr_link(p+RH+36,s->virt);hr_ip(p+RH+52,s->own);return n;
}
static inline int hr_exact(const HRSpec *s,const Detail *d){return hr_valid(s)&&interface_exact(d,s->virt)&&route_live(d)&&(d->flags&(RF_HOST|HR_STATIC|RF_LLINFO))==(RF_HOST|HR_STATIC|RF_LLINFO)&&!(d->flags&RF_GATEWAY)&&(d->have&(RD_DST|RD_IFA|RD_GW))==(RD_DST|RD_IFA|RD_GW)&&d->dst==s->peer&&d->ifa==s->own&&(!(d->have&RD_MASK)||d->mask==UINT32_MAX)&&d->gw_family==18&&d->gw_link==s->virt&&d->gw==HR_MAC_MATCH;}
/* ACK only corroborates the exact request sequence. Must separately GET. */
static inline int hr_ack(const uint8_t *p,size_t n,unsigned op,uint32_t seq){if(n<RH||n>RCAP||le16(p)!=n||p[2]!=3||p[3]!=op||le32(p+20)!=seq)return 0;return le32(p+24)?-1:1;}
/* Only trusted launcher may instantiate this context. Its guard proves
 * fresh interface ownership, exact local /32 alias, and serialized access.
 * These are external prerequisites, not guarantees of the route socket. */
typedef struct {HRSpec spec;Detail baseline,installed;uint32_t seq,control,relay;NURelays relays;unsigned state;int (*guard)(void *,const HRSpec *,int quiescent);void *ctx;} HRVita;
enum { HR_NEW,HR_PENDING,HR_LIVE,HR_UNCERTAIN,HR_CLOSED };
int vt_host_route_add(HRVita *);
int vt_host_route_live(HRVita *);
int vt_host_route_remove(HRVita *);
int vt_host_route_underlay(HRVita *);
int vt_host_route_pre_alias(HRVita *);
int vt_host_route_peer_fallback(HRVita *);
int vt_host_route_capture(HRVita *,Detail *);
#endif
