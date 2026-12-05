#ifndef VT_ROUTE_DETAIL_H
#define VT_ROUTE_DETAIL_H
#include "local-route.h"
enum { RD_DST=1,RD_GW=2,RD_MASK=4,RD_IFP=16,RD_IFA=32 };
enum { RF_UP=1,RF_GATEWAY=2,RF_HOST=4,RF_REJECT=8,RF_LLINFO=0x400,RF_BLACKHOLE=0x1000 };
typedef struct { uint32_t flags,pid,dst,mask,ifa,gw;unsigned index,link_index,name_match,gw_link,gw_family,have,bits,mask_family; } Detail;
/* Strict message bounds; shortened mask is legal (family is not meaningful for a mask). */
static inline int detail_parse(const uint8_t *p,size_t n,uint32_t seq,const char *name,Detail *o){
 *o=(Detail){0};if(n<RH||n>RCAP||le16(p)!=n||p[2]!=3||p[3]!=4||le32(p+20)!=seq)return 0;
 o->index=le16(p+4);o->flags=le32(p+8);o->bits=le32(p+12);o->pid=le32(p+16);
 if(le32(p+24))return -1;
 if(o->bits&~255u)return -2;
 size_t off=RH;
 for(unsigned i=0;i<8;i++)if(o->bits&(1u<<i)){
  if(n-off<4)return -2;
  const uint8_t *a=p+off;unsigned l=a[0],step=l?(l+3u)&~3u:4u;
  if(step>n-off||(i!=2&&l<2))return -2;
  if(i==2){o->mask_family=l>=2?a[1]:0;for(unsigned j=0;j<4;j++)if(j+4<l)o->mask|=(uint32_t)a[j+4]<<(24-8*j);o->have|=RD_MASK;}
  if(i==0&&l>=8&&a[1]==2){o->dst=be32(a+4);o->have|=RD_DST;}
  if(i==1){o->gw_family=a[1];if(l>=8&&a[1]==2){o->gw=be32(a+4);o->have|=RD_GW;}else if(l>=8&&a[1]==18){if(8u+a[5]+a[6]+a[7]>l)return -2;o->gw_link=le16(a+2);o->have|=RD_GW;}}
  if(i==4&&l>=8&&a[1]==18){if(8u+a[5]+a[6]+a[7]>l)return -2;o->link_index=le16(a+2);o->name_match=a[5]==strlen(name)&&!memcmp(a+8,name,a[5]);o->have|=RD_IFP;}
  if(i==5&&l>=8&&a[1]==2){o->ifa=be32(a+4);o->have|=RD_IFA;}
  off+=step;
 }
 return off==n?1:-2;
}
static inline int interface_exact(const Detail *d,unsigned idx){return idx&&d->index==idx&&d->link_index==idx&&d->name_match&&(d->have&RD_IFP);}
static inline int route_live(const Detail *d){return (d->flags&RF_UP)&&!(d->flags&(RF_REJECT|RF_BLACKHOLE));}
static inline int direct_gateway(const Detail *d,unsigned idx){return (d->have&RD_GW)&&((d->gw_family==18&&d->gw_link==idx)||(d->gw_family==2&&d->gw==LOCAL_IP));}
static inline int network_exact(const Detail *d,unsigned idx){return interface_exact(d,idx)&&route_live(d)&&!(d->flags&(RF_GATEWAY|RF_HOST|RF_LLINFO))&&(d->have&(RD_DST|RD_MASK|RD_IFA))==(RD_DST|RD_MASK|RD_IFA)&&d->dst==TEST_NET&&d->mask==TEST_MASK&&d->ifa==LOCAL_IP&&direct_gateway(d,idx);}
static inline int peer_exact(const Detail *d,unsigned idx){
 if(network_exact(d,idx))return 1;
 /* A cloned ARP entry can be a host route with GATEWAY|LLINFO and AF_LINK,
    but only accept exact peer, our IFA and link indices; never an IP gateway. */
 return interface_exact(d,idx)&&route_live(d)&&(d->flags&(RF_HOST|RF_LLINFO))==(RF_HOST|RF_LLINFO)&&(d->have&(RD_DST|RD_IFA|RD_GW))==(RD_DST|RD_IFA|RD_GW)&&d->dst==PEER_IP&&d->ifa==LOCAL_IP&&(!(d->have&RD_MASK)||d->mask==0xffffffffu)&&d->gw_family==18&&d->gw_link==idx;
}
static inline int connected_pair(const Detail *net,const Detail *peer,unsigned idx){return net->pid==peer->pid&&network_exact(net,idx)&&peer_exact(peer,idx);}
static inline unsigned detail_key(uint32_t a){return a==0?1:a==TEST_NET?2:a==LOCAL_IP?3:a==PEER_IP?4:a==TEST_NET+3?5:6;}
#endif
