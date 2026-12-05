#ifndef VT_OUTER_ROUTE_H
#define VT_OUTER_ROUTE_H
#include "route-detail.h"
typedef struct {uint32_t local,peer;unsigned local_port,peer_port,wifi_index;} OuterSpec;
static inline int private_ip(uint32_t ip){return (ip>>24)==10||(ip>>20)==0xac1||(ip>>16)==0xc0a8;}
static inline int outer_spec(const OuterSpec *s){return s&&private_ip(s->local)&&private_ip(s->peer)&&s->local!=s->peer&&s->local_port>=1024&&s->local_port<=65535&&s->peer_port>=1024&&s->peer_port<=65535&&s->local_port!=s->peer_port&&s->wifi_index>0&&s->wifi_index<=65535;}
static inline int outer_route(const OuterSpec *s,const Detail *d){
 if(!outer_spec(s)||!d||!interface_exact(d,s->wifi_index)||!route_live(d)||(d->have&(RD_DST|RD_IFA|RD_GW))!=(RD_DST|RD_IFA|RD_GW)||d->ifa!=s->local)return 0;
 int link=d->gw_family==18&&d->gw_link==s->wifi_index;
 if(d->flags&RF_HOST)return link&&(d->flags&RF_LLINFO)&&d->dst==s->peer&&(!(d->have&RD_MASK)||d->mask==UINT32_MAX);
 if((d->flags&(RF_GATEWAY|RF_LLINFO))||!(d->have&RD_MASK)||!d->mask||d->mask>=0xfffffffeu||!((link)||(d->gw_family==2&&d->gw==s->local)))return 0;
 uint32_t inv=~d->mask;if(inv&(inv+1u))return 0; /* contiguous prefix */
 if((s->local&d->mask)!=d->dst||(s->peer&d->mask)!=d->dst)return 0;
 return (s->local&inv)&&((s->local&inv)!=inv)&&(s->peer&inv)&&((s->peer&inv)!=inv);
}
#endif
