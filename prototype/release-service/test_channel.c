#include "packet-channel.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
static PacketChannel c;
static void w16(uint8_t *p,unsigned x){p[0]=x>>8;p[1]=x;}
static void w32(uint8_t *p,uint32_t x){w16(p,x>>16);w16(p+2,x);}
static void udp(uint8_t *p,uint32_t a,uint32_t b,unsigned sp,unsigned dp){memset(p,0,32);p[0]=0x45;p[8]=64;p[9]=17;w16(p+2,32);w32(p+12,a);w32(p+16,b);w16(p+20,sp);w16(p+22,dp);w16(p+24,12);unsigned s=tf_sum(p,20,0);while(s>>16)s=(s&65535)+(s>>16);w16(p+10,(~s)&65535);}
int main(void){PCPeer peers[ME_N]={0};uint32_t own=0x64400101;for(unsigned i=0;i<ME_N;i++){peers[i].ip=own+i+1;peers[i].key[0]=i+1;}peers[4].count=1;peers[4].rule[0]=(PCRule){17,12345,12345};
 for(unsigned k=0;k<10000;k++){
  RSNetwork n={0,0,1,1},n2={14,6,2,1};RSTicket t={2ull*k+1,n},t2={2ull*k+2,n2};uint8_t packet[32],out[TF_MTU];size_t z=0;assert(!pc_open(&c,t,own,peers,5));
  for(unsigned i=0;i<ME_N;i++){udp(packet,peers[i].ip,own,443,5000+i);assert(pc_receive(&c,t,n,i,peers[i].key,packet,32,1)==EACCES);udp(packet,own,peers[i].ip,5000+i,443);for(unsigned j=0;j<PC_DEPTH;j++)assert(!pc_offer(&c,t,n,packet,32));assert(pc_offer(&c,t,n,packet,32)==EAGAIN);}
  for(unsigned i=0;i<ME_N;i++){assert(!pc_send(&c,t,n,i,peers[i].key,out,sizeof out,&z,2)&&z==32);udp(packet,peers[i].ip,own,443,5000+i);assert(pc_receive(&c,t,n,i,peers[i].key,packet,32,2)==EACCES);assert(!pc_sent(&c,t,n,i,peers[i].key,PC_RETRY,2));assert(!pc_send(&c,t,n,i,peers[i].key,out,sizeof out,&z,2));assert(!pc_sent(&c,t,n,i,peers[i].key,PC_DROP,2));assert(pc_receive(&c,t,n,i,peers[i].key,packet,32,2)==EACCES);assert(!pc_send(&c,t,n,i,peers[i].key,out,sizeof out,&z,2));assert(!pc_sent(&c,t,n,i,peers[i].key,PC_SENT,2));assert(pc_receive(&c,t,n,i,peers[(i+1)%ME_N].key,packet,32,3)==EACCES);assert(!pc_receive(&c,t,n,i,peers[i].key,packet,32,3));assert(!pc_take(&c,t,n,i,out,sizeof out,&z)&&z==32&&!memcmp(out,packet,32));}
  udp(packet,peers[4].ip,own,8888,12345);assert(!pc_receive(&c,t,n,4,peers[4].key,packet,32,3));assert(!pc_take(&c,t,n,4,out,sizeof out,&z));
  assert(!pc_live(&c,t,n2));assert(pc_send(&c,t,n2,0,peers[0].key,out,sizeof out,&z,4)==ESTALE&&!z);assert(!pc_revoke(&c,t));assert(!c.active&&!c.count);assert(pc_open(&c,t,own,peers,5)==EINVAL);assert(!pc_open(&c,t2,own,peers,5));
  assert(pc_send(&c,t2,n2,0,peers[0].key,out,sizeof out,&z,5)==EAGAIN&&!z);udp(packet,peers[0].ip,own,443,5000);assert(pc_receive(&c,t2,n2,0,peers[0].key,packet,32,5)==EACCES);assert(pc_revoke(&c,t)==ESTALE&&c.active);assert(!pc_revoke(&c,t2));
 }puts("PACKET_CHANNEL_PASS 10000 five-peer cycles; queue isolation, exact reply policy, stale generation, fresh flow table");}
