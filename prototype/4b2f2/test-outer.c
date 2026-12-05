#include "outer-route.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 OuterSpec s={0xc0a83220u,0xc0a832f1u,48243,48244,3};
 Detail d={.flags=0x141,.dst=0xc0a83200u,.mask=0xffffff00u,.ifa=s.local,.index=3,.link_index=3,.name_match=1,.gw_link=3,.gw_family=18,.have=RD_DST|RD_GW|RD_MASK|RD_IFP|RD_IFA};
 assert(outer_route(&s,&d));
 Detail x=d;x.ifa++;assert(!outer_route(&s,&x));x=d;x.index=4;assert(!outer_route(&s,&x));x=d;x.link_index=4;assert(!outer_route(&s,&x));
 x=d;x.mask=0;assert(!outer_route(&s,&x));x=d;x.mask=0xff00ff00u;assert(!outer_route(&s,&x));x=d;x.flags|=RF_GATEWAY;assert(!outer_route(&s,&x));x=d;x.flags|=RF_REJECT;assert(!outer_route(&s,&x));x=d;x.flags|=RF_BLACKHOLE;assert(!outer_route(&s,&x));
 x=d;x.gw_family=2;x.gw=s.local;assert(outer_route(&s,&x));x.gw=s.peer;assert(!outer_route(&s,&x));
 x=d;x.flags=RF_UP|RF_HOST|RF_LLINFO|RF_GATEWAY;x.dst=s.peer;x.mask=UINT32_MAX;assert(outer_route(&s,&x));x.have&=~RD_MASK;assert(outer_route(&s,&x));x.gw_link=4;assert(!outer_route(&s,&x));
 OuterSpec y=s;y.peer=0x08080808;assert(!outer_spec(&y));y=s;y.peer=0xc0a832ffu;assert(!outer_route(&y,&d));y=s;y.peer=0xc0a83200u;assert(!outer_route(&y,&d));y=s;y.peer_port=y.local_port;assert(!outer_spec(&y));
 puts("PASS outer Wi-Fi route, private endpoints, exact source and index, subnet/ARP clone, reject default/gateway/broadcast");
}
