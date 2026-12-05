#include "pilot69-wire.h"
#include <assert.h>
#include <stdio.h>
static void w16(uint8_t *p,unsigned x){p[0]=x>>8;p[1]=x;}
static void w32(uint8_t *p,uint32_t x){w16(p,x>>16);w16(p+2,x);}
int main(void){P69Message s={.op=P69_START,.own=0x64400101,.peer=0x64400102,.nonce={1}},r=s;uint8_t p[P69_LEN]={0};assert(p69_start_valid(&s));assert(p69_same(&s,&r));r.epoch++;assert(!p69_same(&s,&r));
 for(unsigned in=0;in<2;in++){memset(p,0,sizeof p);p[0]=0x45;w16(p+2,P69_LEN);p[8]=64;p[9]=17;w32(p+12,in?s.peer:s.own);w32(p+16,in?s.own:s.peer);w16(p+20,in?P69_PEER_PORT:P69_LOCAL_PORT);w16(p+22,in?P69_LOCAL_PORT:P69_PEER_PORT);w16(p+24,P69_LEN-20);memcpy(p+28,s.nonce,P69_BODY);assert(p69_ip(p,sizeof p,&s,in));assert(!p69_ip(p,sizeof p,&s,!in));for(unsigned i=28;i<P69_LEN;i++){p[i]^=1;assert(!p69_ip(p,sizeof p,&s,in));p[i]^=1;}for(unsigned n=0;n<P69_LEN;n++)assert(!p69_ip(p,n,&s,in));}
 puts("PILOT69_WIRE_PASS exact selected addresses, ports, epoch and nonce");return 0;}
