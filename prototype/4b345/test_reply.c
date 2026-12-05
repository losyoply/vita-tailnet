#include "config.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
extern int cfg_remote_init(unsigned,uint32_t,const uint8_t *);
extern void cfg_remote_close(void);
extern int cfg_remote_start(unsigned,uint8_t *,size_t,size_t *);
extern int cfg_remote_recv(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *,int *);
extern int cfg_remote_send(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *);
extern void cfg_test_advance(unsigned);
static void w16(uint8_t *b,unsigned n){b[0]=n>>8;b[1]=n;}
static void w32(uint8_t *b,uint32_t n){w16(b,n>>16);w16(b+2,n);}
static void packet(uint8_t *b,uint32_t src,uint32_t dst,unsigned sp,unsigned dp){memset(b,0,32);b[0]=0x45;b[3]=32;b[8]=64;b[9]=17;w32(b+12,src);w32(b+16,dst);w16(b+20,sp);w16(b+22,dp);b[25]=12;b[31]=42;unsigned sum=0;for(unsigned i=0;i<20;i+=2)sum+=((unsigned)b[i]<<8)|b[i+1];while(sum>>16)sum=(sum&65535)+(sum>>16);w16(b+10,~sum);}
static uint32_t ip=0x64400101,peer=0x64400102;static uint8_t peer_key[32];
static void handshake(void){uint8_t w[MP_WIRE_MAX],r[MP_WIRE_MAX];size_t n=0,z=0;int kind=0;struct cfg_event e;uint64_t epoch=cfg_epoch();assert(!cfg_remote_start(0,w,sizeof w,&n));assert(!cfg_receive_wire(peer_key,w,n,epoch,&e)&&e.kind==1);assert(!cfg_remote_recv(0,e.bytes,e.len,r,sizeof r,&z,&kind)&&kind==1);assert(!cfg_receive_wire(peer_key,r,z,epoch,&e)&&e.kind==0);}
static int incoming(unsigned sp,unsigned dp){uint8_t p[32],w[MP_WIRE_MAX];size_t n=0;struct cfg_event e;packet(p,peer,ip,sp,dp);assert(!cfg_remote_send(0,p,32,w,sizeof w,&n));int rc=cfg_receive_wire(peer_key,w,n,cfg_epoch(),&e);if(!rc)assert(e.kind==2&&e.len==32&&!memcmp(e.bytes,p,32));return rc;}
static int reply(unsigned sp,unsigned dp){uint8_t p[32],out[MP_WIRE_MAX];size_t n=0;int kind=0;struct cfg_event e;packet(p,ip,peer,sp,dp);int rc=cfg_send_ip(p,32,cfg_epoch(),&e);if(!rc){assert(e.kind==1);assert(!cfg_remote_recv(0,e.bytes,e.len,out,sizeof out,&n,&kind)&&kind==2&&n==32&&!memcmp(p,out,32));}return rc;}
int main(void){
 uint8_t sk[32],psk[32],pub[32];memset(sk,0x17,32);memset(psk,0x29,32);assert(!cfg_init(ip,sk,pub));
 struct mp_node tmp;assert(!mp_init_key(&tmp,peer,psk));memcpy(peer_key,tmp.pub,32);mp_fini(&tmp);
 struct cfg_snapshot s={.generation=1,.ip=ip,.count=1};s.peers[0].ip=peer;memcpy(s.peers[0].key,peer_key,32);s.peers[0].count=1;s.peers[0].rules[0]=(struct mp_rule){MP_IN,17,6001};assert(!cfg_apply(&s)&&!cfg_enable(1)&&!cfg_remote_init(0,peer,psk));handshake();
 assert(reply(6001,5001)==EACCES);assert(!incoming(5001,6001));assert(!reply(6001,5001));assert(reply(6002,5001)==EACCES&&reply(6001,5002)==EACCES);
 cfg_test_advance(29999);assert(!reply(6001,5001));cfg_test_advance(2);assert(reply(6001,5001)==EACCES);
 assert(!incoming(5001,6001)&&!reply(6001,5001));assert(!cfg_sleep(1)&&!cfg_sleep(0));assert(reply(6001,5001)==EACCES);
 cfg_remote_close();assert(!cfg_remote_init(0,peer,psk));handshake();assert(!incoming(5001,6001)&&!reply(6001,5001));s.generation=2;s.peers[0].count=0;assert(!cfg_apply(&s));assert(reply(6001,5001)==EACCES);
 cfg_remote_close();cfg_close();explicit_bzero(sk,32);explicit_bzero(psk,32);
 struct ur_entry table[UR_COUNT]={0};for(unsigned i=0;i<UR_COUNT;i++)assert(ur_add(table,6001,5001+i,1));assert(!ur_add(table,6001,9999,1));assert(ur_allow(table,6001,5001,UR_TTL)&&!ur_allow(table,6001,5001,UR_TTL+1));assert(ur_add(table,6001,9999,UR_TTL+1));assert(!ur_allow(table,6001,9999,0));
 puts("NATIVE_UDP_REPLY_PASS actual encrypted UDP request/reply without outbound static rule; exact tuple, expiry, sleep/revoke, bounded table");return 0;
}
