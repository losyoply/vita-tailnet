#include <assert.h>
#include <stdio.h>
#include "route-detail.h"
static unsigned make(uint8_t *p,int host){
 memset(p,0,RCAP);unsigned n=RH;put32(p+8,host?0x407:1);put32(p+12,0x37);put32(p+16,11);put32(p+20,22);p[2]=3;p[3]=4;p[4]=4;
 p[n]=16;p[n+1]=2;w32(p+n+4,host?PEER_IP:TEST_NET);n+=16;
 p[n]=8;p[n+1]=18;p[n+2]=4;n+=8;
 p[n]=8;p[n+1]=255;w32(p+n+4,host?0xffffffffu:TEST_MASK);n+=8;
 p[n]=16;p[n+1]=18;p[n+2]=4;p[n+5]=6;memcpy(p+n+8,"other0",6);n+=16;
 p[n]=16;p[n+1]=2;w32(p+n+4,LOCAL_IP);n+=16;p[0]=n;return n;
}
int main(void){
 uint8_t b[RCAP];Detail net={0},peer={0};unsigned n=make(b,0);assert(detail_parse(b,n,22,"other0",&net)==1&&network_exact(&net,4));assert(!network_exact(&net,3));for(unsigned i=0;i<n;i++){Detail tmp;assert(detail_parse(b,i,22,"other0",&tmp)!=1);}
 n=make(b,1);assert(detail_parse(b,n,22,"other0",&peer)==1&&connected_pair(&net,&peer,4));Detail x=peer;x.pid++;assert(!connected_pair(&net,&x,4));x=peer;x.ifa=0;assert(!peer_exact(&x,4));x=peer;x.gw_family=2;assert(!peer_exact(&x,4));x=peer;x.flags|=RF_REJECT;assert(!peer_exact(&x,4));x=peer;x.flags|=RF_BLACKHOLE;assert(!peer_exact(&x,4));x=peer;x.gw_link=3;assert(!peer_exact(&x,4));x=peer;x.mask=TEST_MASK;assert(!peer_exact(&x,4));x=peer;x.have&=~RD_MASK;assert(peer_exact(&x,4));x=net;x.mask=0;assert(!network_exact(&x,4));x=net;x.flags|=RF_GATEWAY;assert(!network_exact(&x,4));x=net;x.gw_family=2;x.gw=LOCAL_IP;assert(network_exact(&x,4));assert(!connected_pair(&peer,&net,4));puts("route detail: masked network and host clone, strict interface/IFA/gateway, truncation and rejection gates passed");
}
