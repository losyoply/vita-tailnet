#include "scheduler.h"
#include <assert.h>
#define H 0x64400001u
#define A 0x64400002u
#define B 0x64400003u
static GManager g;static struct vr_plan r;static struct cfg_snapshot snap;static GEvent e,last;
static uint64_t now;static unsigned checks,delivered[2],inbound[2],handshakes[2],ignored_b;
static uint8_t pkt[MP_MTU],wire[MP_WIRE_MAX],plain[MP_MTU];
extern int cfg_remote_init(unsigned,uint32_t,const uint8_t *);
extern void cfg_remote_close(void);
extern int cfg_remote_recv(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *,int *);
extern int cfg_remote_send(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *);
#define C(x) do{checks++;if(!(x)){fprintf(stderr,"FAIL line=%d %s now=%llu\n",__LINE__,#x,(unsigned long long)now);exit(1);}}while(0)
static void w16(uint8_t *p,unsigned x){p[0]=x>>8;p[1]=x;}
static void w32(uint8_t *p,uint32_t x){for(unsigned i=0;i<4;i++)p[i]=x>>(24-8*i);}
static unsigned ck(unsigned sum){while(sum>>16)sum=(sum&65535)+(sum>>16);return (~sum)&65535;}
static int zero(const void *v,size_t n){const uint8_t *p=v;while(n--)if(*p++)return 0;return 1;}
static int stopped_clean(void){GManager a=g;a.lease=0;return zero(&a,sizeof a);}
static size_t packet(uint8_t *p,uint32_t src,uint32_t dst,unsigned flow,unsigned tag,int reverse,size_t n){
 unsigned tcp=flow>=2,port=flow%2+1;size_t h=tcp?40:28;C(n>=h&&n<=MP_MTU);memset(p,0,n);p[0]=0x45;p[8]=64;p[9]=tcp?6:17;w16(p+2,n);w16(p+6,0x4000);w32(p+12,src);w32(p+16,dst);w16(p+20,(reverse?5000:6000)+port);w16(p+22,(reverse?6000:5000)+port);
 if(tcp){w32(p+24,tag);p[32]=0x50;p[33]=0x18;w16(p+34,4096);}else w16(p+24,n-20);
 for(size_t i=h;i<n;i++)p[i]=(uint8_t)(tag*31u+i*17u+(i>>8)*13u+flow);
 if(n>h)p[h]=(uint8_t)tag;
 w16(p+10,ck(tf_sum(p,20,0)));unsigned sum=ck(tf_sum(p+20,n-20,tf_sum(p+12,8,p[9]+n-20)));w16(p+(tcp?36:26),!tcp&&!sum?65535:sum);GPacket m;C(gp_parse(p,n,&m)&&m.src==src&&m.dst==dst);return n;
}
static void advance(unsigned ms){tnshim_host_advance_ns((uint64_t)ms*1000000);now+=ms;}
static size_t length_for(unsigned tag,unsigned flow){static const unsigned sizes[]={64,128,257,513,1024,1420,41,77};return sizes[(tag+flow)%8];}
static void setup(void){
 uint8_t local[32]={9},keys[2][32]={{23},{37}},pub[32];static struct mp_node tmp;
 C(cfg_init(H,local,pub)==0);snap=(struct cfg_snapshot){.generation=1,.ip=H,.count=2};
 for(unsigned i=0;i<2;i++){
  struct cfg_peer *p=&snap.peers[i];p->ip=A+i;C(mp_init_key(&tmp,p->ip,keys[i])==0);memcpy(p->key,tmp.pub,32);mp_fini(&tmp);p->count=8;
  for(unsigned f=0;f<4;f++){p->rules[f*2]=(struct mp_rule){MP_OUT,f<2?17:6,5001+f%2};p->rules[f*2+1]=(struct mp_rule){MP_IN,f<2?17:6,6001+f%2};}
  C(cfg_remote_init(i,p->ip,keys[i])==0);
 }
 C(cfg_apply(&snap)==0&&cfg_enable(1)==0);r=(struct vr_plan){.pending={{A,H,7,1},{B,H,7,1}},.count=2,.owner=1,.ready=1};
 struct vr_plan bad=r;bad.pending[1].dst=A;C(gm_start(&g,&bad)==EACCES&&zero(&g,sizeof g));C(gm_start(&g,&r)==0);
}
static void offer(unsigned i,unsigned flow,unsigned tag){size_t n=packet(pkt,H,A+i,flow,tag,0,length_for(tag,flow));C(gm_offer(&g,&r,pkt,n,now)==0);}
static void receive_reply(unsigned i,const uint8_t *p,size_t n){
 C(gm_receive(&g,&r,snap.peers[i].key,p,n,now,&e)==0&&gm_current(&g,&r,&e));
 C(e.event.kind==MC_WIRE&&e.event.ip==A+i&&e.event.len==32);size_t z=0;int kind=-1;C(cfg_remote_recv(i,e.event.bytes,e.event.len,wire,sizeof wire,&z,&kind)==0&&kind==0&&z==0);
}
/* Real independent C Noise remote nodes, no network sockets. On outbound
 * verify every plaintext byte, FIFO order, protocol and peer identity. */
static void dispatch(int allow_b,unsigned expected_tag[2]){
 if(!e.event.kind)return;
 C(gm_current(&g,&r,&e)&&e.event.kind==MC_WIRE);unsigned i=e.event.ip-A;C(i<2);last=e;
 unsigned type=e.event.bytes[0];size_t n=0;int kind=-1;
 if(type==1){handshakes[i]++;if(i==1&&!allow_b){ignored_b++;return;}C(cfg_remote_recv(i,e.event.bytes,e.event.len,wire,sizeof wire,&n,&kind)==0&&kind==1&&n==92);receive_reply(i,wire,n);return;}
 C(type==4);C(cfg_remote_recv(i,e.event.bytes,e.event.len,plain,sizeof plain,&n,&kind)==0);
 if(kind==0){C(!n);return;}C(kind==2);unsigned tag=expected_tag[i],flow=tag%4;size_t z=packet(pkt,H,A+i,flow,tag,0,length_for(tag,flow));C(n==z&&!memcmp(pkt,plain,z));expected_tag[i]++;delivered[i]++;
 /* Return matching flow in opposite direction, from same authenticated
    remote. Reject the wrong supplied peer key before accepting the packet. */
 z=packet(pkt,A+i,H,flow,tag,1,length_for(tag,flow));C(cfg_remote_send(i,pkt,z,wire,sizeof wire,&n)==0);GEvent out;
 C(gm_receive(&g,&r,snap.peers[1-i].key,wire,n,now,&out)==EACCES&&zero(&out,sizeof out));
 C(gm_receive(&g,&r,snap.peers[i].key,wire,n,now,&out)==0&&gm_current(&g,&r,&out)&&out.event.kind==MC_IP&&out.event.ip==A+i&&out.event.len==z&&!memcmp(out.event.bytes,pkt,z));inbound[i]++;
 C(gm_receive(&g,&r,snap.peers[i].key,wire,n,now,&out)!=0&&zero(&out,sizeof out));
}
static void step(int allow_b,unsigned tags[2]){C(gm_step(&g,&r,now,&e)==0);dispatch(allow_b,tags);advance(1);}
int main(void){
 setup();unsigned tags[2]={0,0};
 for(unsigned f=0;f<4;f++){offer(0,f,f);offer(1,f,f);}size_t n=packet(pkt,H,A,0,99,0,65);C(gm_offer(&g,&r,pkt,n,now)==ENOSPC&&g.peer[0].count==4&&g.peer[1].count==4);
 n=packet(pkt,H,0x64400004,0,9,0,64);C(gm_offer(&g,&r,pkt,n,now)==EACCES);n=packet(pkt,B,A,0,9,0,64);C(gm_offer(&g,&r,pkt,n,now)==EINVAL);n=packet(pkt,H,A,2,9,0,64);pkt[42]^=1;C(gm_offer(&g,&r,pkt,n,now)==EINVAL);
 n=packet(pkt,H,A,0,9,0,64);w16(pkt+22,7000);w16(pkt+26,0);GPacket m;C(gp_parse(pkt,n,&m)&&m.dp==7000&&gm_offer(&g,&r,pkt,n,now)==EACCES);w16(pkt+24,7);C(!gp_parse(pkt,n,&m));
 /* Four flows on A must complete while B is unreachable and its private
    queue is full. Then recover B on its actual handshake retry timer. */
 for(unsigned j=0;j<100&&delivered[0]<4;j++)step(0,tags);
 C(delivered[0]==4&&inbound[0]==4&&delivered[1]==0&&g.peer[1].count==4&&ignored_b==1);
 advance(5100);for(unsigned j=0;j<100&&delivered[1]<4;j++)step(1,tags);C(delivered[1]==4&&inbound[1]==4&&handshakes[1]>=2);
 puts("PASS independent peer queues: offline peer did not block healthy peer, queued flows survived handshake retry");
 /* 2000 interleaved packets per peer, mixed protocols/ports, variable
    lengths, exact per-peer FIFO and authenticated reply verification. */
 for(unsigned j=4;j<2004;j+=4){for(unsigned k=0;k<4;k++){offer(0,(j+k)%4,j+k);offer(1,(j+k)%4,j+k);}unsigned target=j+4;for(unsigned tries=0;tries<100&&(delivered[0]<target||delivered[1]<target);tries++)step(1,tags);C(delivered[0]==target&&delivered[1]==target);}
 C(inbound[0]==2004&&inbound[1]==2004&&g.emitted==4008&&!g.peer[0].count&&!g.peer[1].count);
 puts("PASS 4008 outbound and 4008 authenticated inbound packets, two peers, eight flow tuples, exact bytes and replay/cross-key rejection");
 /* Same peer's cryptographically authenticated but invalid TCP checksum
    must never be delivered as a native event. */
 n=packet(pkt,A,H,2,123,1,64);pkt[45]^=1;C(!gp_parse(pkt,n,&m));size_t z=0;C(cfg_remote_send(0,pkt,n,wire,sizeof wire,&z)==0);C(gm_receive(&g,&r,snap.peers[0].key,wire,z,now,&e)==EACCES&&zero(&e,sizeof e));
 /* Advance both host crypto time and trusted scheduler clock in 10s
    steps while traffic stays active. This runs actual re-handshakes;
    it is not an elapsed wall-time or native hardware soak test. */
 unsigned old_a=handshakes[0],old_b=handshakes[1];
 for(unsigned j=2004;j<2020;j++){advance(10000);offer(0,j%4,j);offer(1,j%4,j);for(unsigned k=0;k<100&&(delivered[0]<j+1||delivered[1]<j+1);k++)step(1,tags);C(delivered[0]==j+1&&delivered[1]==j+1);for(unsigned k=0;k<4;k++)step(1,tags);}
 C(handshakes[0]>old_a&&handshakes[1]>old_b&&inbound[0]==2020&&inbound[1]==2020);printf("PASS simulated 160s active traffic, actual peer re-handshakes A=%u B=%u, exact data after rekey\n",handshakes[0]-old_a,handshakes[1]-old_b);
 /* Expire queued data before encryption. No output can carry expired tag. */
 offer(0,0,2020);offer(1,0,2020);advance(GM_TTL_MS);for(unsigned j=0;j<4;j++){C(gm_step(&g,&r,now,&e)==0);if(e.event.kind)C(e.event.kind==MC_WIRE&&(e.event.bytes[0]!=4||e.event.len==32));advance(1);}C(g.expired==2&&!g.peer[0].count&&!g.peer[1].count);
 C(gm_current(&g,&r,&last));offer(0,0,2020);struct vr_plan changed=r;changed.pending[0].ifindex=8;C(gm_step(&g,&changed,now,&e)==ESTALE&&stopped_clean()&&zero(&e,sizeof e));
 C(gm_start(&g,&r)==0&&!gm_current(&g,&r,&last));offer(1,0,2020);C(cfg_sleep(1)==0);C(!gm_current(&g,&r,&last)&&stopped_clean());C(gm_offer(&g,&r,pkt,n,now)==ECANCELED);
 C(cfg_sleep(0)==0&&gm_start(&g,&r)==0);C(!gm_current(&g,&r,&last));offer(0,0,2020);C(cfg_revoke(2)==0);C(gm_step(&g,&r,now,&e)==ESTALE&&stopped_clean()&&zero(&e,sizeof e));
 cfg_remote_close();cfg_close();printf("PASS expiration, route mutation, sleep/epoch, revoke and wipe; %u checks; scheduler bytes=%zu\n",checks,sizeof g);return 0;
}
