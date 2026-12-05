#include "host_route.h"
#include "local_identity.h"
#include <assert.h>
#include <stdio.h>
int main(void){uint8_t b[133]={0},out[32];memcpy(b,"VLI1",4);for(unsigned i=0;i<4;i++)memset(b+4+32*i,i+1,32);assert(vi_node(b,132,out)&&out[0]==2&&out[31]==2);assert(!vi_node(b,133,out)&&!out[0]);for(unsigned i=0;i<4;i++){uint8_t c[133];memcpy(c,b,133);memset(c+4+32*i,0,32);assert(!vi_node(c,132,out)&&!out[0]);}memcpy(b+36,b+4,32);assert(!vi_node(b,132,out));
 HRSpec s={0x64400101,0x64400102,3,7,42};uint8_t q[RH+64];for(unsigned op=1;op<=2;op++){unsigned n=hr_request(&s,op,5,q,sizeof q);assert(n==sizeof q&&q[3]==op&&le32(q+8)==(RF_UP|RF_HOST|HR_STATIC)&&le32(q+12)==(RD_DST|RD_GW|RD_IFP|RD_IFA));assert(be32(q+RH+4)==s.peer&&be32(q+RH+52)==s.own&&le16(q+RH+18)==7&&le16(q+RH+34)==7);assert(hr_ack(q,n,op,5)==1&&!hr_ack(q,n,op,6));put32(q+24,17);assert(hr_ack(q,n,op,5)==-1);}
 Detail d={.flags=RF_UP|RF_HOST|HR_STATIC,.dst=s.peer,.ifa=s.own,.index=7,.link_index=7,.name_match=1,.gw_family=18,.gw_link=7,.have=RD_DST|RD_IFA|RD_GW|RD_IFP};assert(hr_exact(&s,&d));d.flags|=RF_GATEWAY;assert(!hr_exact(&s,&d));d.flags&=~RF_GATEWAY;d.mask=0xffffff00;d.have|=RD_MASK;assert(!hr_exact(&s,&d));
 s.peer=0;assert(!hr_request(&s,HR_ADD,1,q,sizeof q));s.peer=0x08080808;assert(!hr_request(&s,HR_DEL,1,q,sizeof q));s.peer=0x64400102;s.virt=s.wifi;assert(!hr_request(&s,HR_ADD,1,q,sizeof q));puts("PLATFORM_BOUNDARY_PASS local VLI1 decode, exact host route encoding/readback, rejects unsafe scope");return 0;}
