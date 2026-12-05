#include "life.h"
#include "user.h"
#include "edge-burst.h"
#include "../4b384/network_plan.h"
#include <assert.h>
#include <stdio.h>
extern int cfg_remote_init(unsigned,uint32_t,const uint8_t *);
extern void cfg_remote_close(void);
extern int cfg_remote_start(unsigned,uint8_t *,size_t,size_t *);
extern int cfg_remote_recv(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *,int *);
extern int cfg_remote_send(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *);
extern void cfg_test_advance(unsigned);
_Static_assert(MP_PEERS==U_PEERS&&MP_PEERS==ME_N&&MP_PEERS==NP_PEERS,"all lane counts");
_Static_assert(sizeof(MLBind)==sizeof(UBind)&&sizeof(CHRecord)==sizeof(URecord),"both sides ABI");
static GManager gm;
static MultiLife ml;
static UPump up;
static ME edge;
static struct vr_plan route;
static CHIdentity owner={42,7,1};
static uint64_t now;
static unsigned count;
static const uint32_t local=0x64400101;
static uint32_t ips[MP_PEERS];
static uint8_t keys[MP_PEERS][32],secret[MP_PEERS][32],nonce[16]={9};
static uint8_t lm[6]={2,0x56,0x54,0x30,1,1},macs[MP_PEERS][6];
typedef struct {size_t n;uint8_t bytes[MP_WIRE_MAX];} Packet;
static Packet pending[MP_PEERS],native_out[MP_PEERS];
static unsigned rx[MP_PEERS],tx[MP_PEERS],drops;
static int copy(void *d,const void *s,size_t n){memcpy(d,s,n);return 0;}
static const CHCopy cp={copy,copy};
static int adapt(int rc){return !rc?U_OK:rc==EAGAIN?U_WAIT:rc==EBUSY?U_BUSY:U_ERR;}
static int ub(void *v,UBind *b){(void)v;return adapt(ml_bind(&ml,owner,b,sizeof *b,&cp,now));}
static int ux(void *v,URecord *r){(void)v;return adapt(ml_exchange(&ml,owner,r,sizeof *r,&cp,now));}
static int uc(void *v){(void)v;return adapt(ml_owner_close(&ml,owner,now));}
static int stopped(void *v){(void)v;return ml_stopped(&ml);}
static int recv_wire(void *v,unsigned i,uint8_t *p,size_t cap,size_t *n){
 (void)v;*n=0;assert(i<count);
 if(!pending[i].n)return U_WAIT;
 assert(cap>=pending[i].n);*n=pending[i].n;memcpy(p,pending[i].bytes,*n);pending[i].n=0;return U_OK;
}
static int send_wire(void *v,unsigned i,const uint8_t *p,size_t n){
 (void)v;assert(i<count);
 if(pending[i].n)return U_BUSY;
 uint8_t buf[MP_WIRE_MAX];size_t z=0;int kind=0;
 int rc=cfg_remote_recv(i,p,n,buf,sizeof buf,&z,&kind);
 if(rc)fprintf(stderr,"remote receive failed lane=%u type=%u length=%zu tick=%llu rc=%d\n",i,p[0],n,(unsigned long long)now,rc);
 assert(!rc);
 if(kind==1){pending[i].n=z;memcpy(pending[i].bytes,buf,z);}
 else if(kind==2){GPacket g;assert(gp_parse(buf,z,&g)&&g.src==local&&g.dst==ips[i]);tx[i]++;}
 return U_OK;
}
static int guard(void *v,uint64_t o){(void)v;return o==route.owner&&!ml_stopped(&ml);}
static void w16(uint8_t *p,unsigned x){p[0]=x>>8;p[1]=x;}
static void w32(uint8_t *p,uint32_t x){w16(p,x>>16);w16(p+2,x);}
static unsigned fold(unsigned s){while(s>>16)s=(s&65535)+(s>>16);return (~s)&65535;}
static size_t ip_packet(uint8_t *p,unsigned i,int incoming,unsigned flags){
 unsigned proto=i%2?6:17,n=proto==6?44:32;
 memset(p,0,n);p[0]=0x45;p[8]=64;p[9]=proto;w16(p+2,n);
 w32(p+12,incoming?ips[i]:local);w32(p+16,incoming?local:ips[i]);
 w16(p+20,incoming?52000+i:8000+i);w16(p+22,incoming?8000+i:52000+i);
 if(proto==6){p[32]=0x50;p[33]=flags;w16(p+34,4096);w16(p+36,fold(tf_sum(p+20,n-20,tf_sum(p+12,8,6+n-20))));}
 else{w16(p+24,n-20);p[31]=42;}
 w16(p+10,fold(tf_sum(p,20,0)));return n;
}
static int pull(void *v,uint8_t *p,size_t cap,size_t *n){
 (void)v;*n=0;assert(cap>=64);
 for(unsigned i=0;i<count;i++)if(native_out[i].n){
  memset(p,0,64);memcpy(p,macs[i],6);memcpy(p+6,lm,6);w16(p+12,0x800);
  memcpy(p+14,native_out[i].bytes,native_out[i].n);native_out[i].n=0;*n=64;return 0;
 }
 return EAGAIN;
}
static int inject(void *v,const uint8_t *p,size_t n){
 (void)v;GPacket g;assert(n==64&&gp_parse(p+14,tf_u16(p+16),&g)&&g.dst==local);
 unsigned i=g.src-ips[0];assert(i<count&&!memcmp(p+6,macs[i],6)&&!native_out[i].n);
 rx[i]++;native_out[i].n=ip_packet(native_out[i].bytes,i,0,0x12);return 0;
}
static int offer(void *v,const uint8_t *p,size_t n){(void)v;return ml_offer(&ml,owner,p,n,now);}
static int take(void *v,unsigned i,uint8_t *p,size_t cap,size_t *n){
 (void)v;*n=0;GEvent e;int rc=ml_native(&ml,owner,ips[i],&e,now);
 if(!rc){assert(e.event.kind==MC_IP&&e.event.len<=cap);*n=e.event.len;memcpy(p,e.event.bytes,*n);}
 return rc;
}
static void tick(void){
 assert(!u_step(&up,now));assert(!ml_step(&ml,owner,now));assert(!me_step(&edge,now));
 cfg_test_advance(1);now++;
}
static void begin(unsigned n){
 count=n;now=0;
 memset(&gm,0,sizeof gm);memset(&ml,0,sizeof ml);memset(&up,0,sizeof up);memset(&edge,0,sizeof edge);
 memset(keys,0,sizeof keys);memset(pending,0,sizeof pending);memset(native_out,0,sizeof native_out);memset(rx,0,sizeof rx);memset(tx,0,sizeof tx);
 uint8_t sk[32],pub[32];memset(sk,17,32);assert(!cfg_init(local,sk,pub));
 for(unsigned i=0;i<n;i++){
  memset(secret[i],35+i,32);ips[i]=local+1+i;memcpy(macs[i],(uint8_t[]){2,0x56,0x54,0x30,2,1},6);
  struct mp_node tmp;assert(!mp_init_key(&tmp,ips[i],secret[i]));memcpy(keys[i],tmp.pub,32);mp_fini(&tmp);
 }
 struct cfg_snapshot cfg={.generation=1,.ip=local,.count=n};
 for(unsigned i=0;i<n;i++){
  cfg.peers[i].ip=ips[i];memcpy(cfg.peers[i].key,keys[i],32);cfg.peers[i].count=1;
  cfg.peers[i].rules[0]=(struct mp_rule){MP_IN,i%2?6:17,8000+i,8000+i};
 }
 assert(!cfg_apply(&cfg)&&!cfg_enable(1));
 memset(&route,0,sizeof route);route.count=n;route.owner=1;route.ready=1;
 for(unsigned i=0;i<n;i++)route.pending[i]=(struct vr_entry){ips[i],local,4,1};
 assert(!gm_start(&gm,&route));assert(!ml_arm(&ml,&gm,&route,owner,nonce,now));
 UBackend user={NULL,ub,ux,uc,stopped,recv_wire,send_wire};
 assert(!u_init_count(&up,&user,nonce,keys,n,now));assert(!u_bind(&up,now));
 MEIO io={NULL,guard,pull,inject,offer,take};assert(!me_start_count(&edge,&io,1,local,lm,ips,macs,n,now));
 for(unsigned i=0;i<n;i++){
  /* The scheduler initiates all lanes on enable. Do not also initiate
   * from the synthetic responder: simultaneous initiation is a distinct
   * interoperability case, not the baseline pipeline test. */
  assert(!cfg_remote_init(i,ips[i],secret[i]));
 }
 for(unsigned i=0;i<80;i++)tick();
}
static void resume_boundary(void){
 ChannelResume r={0};uint8_t wire[148]={1};
 /* Model a successful PUT whose completion was not seen by userland. */
 CHRecord m={.abi=CH_ABI,.op=CH_PUT,.seq=up.lane[0].put,.len=sizeof wire,.lease=up.lease,.epoch=up.epoch,.owner=up.owner};
 memcpy(m.nonce,up.nonce,16);memcpy(m.key,up.keys[0],32);memcpy(m.bytes,wire,sizeof wire);
 assert(!ml_exchange(&ml,owner,&m,sizeof m,&cp,now));
 up.lane[0].rx.len=sizeof wire;up.lane[0].tx.len=sizeof wire;
 uint64_t epoch=gm.epoch,lease=gm.lease;
 assert(ch_resume_sync(&ml.channel,&gm,&route,(CHIdentity){99,7,1},now,6,&r)==ESTALE);
 assert(!ch_resume_sync(&ml.channel,&gm,&route,owner,now,6,&r));
 assert(r.put[0]==up.lane[0].put+1&&gm.epoch==epoch&&gm.lease==lease);
 assert(!ml.channel.peer[0].rx.count&&!ml.channel.peer[0].tx.count&&gm.active);
 ChannelResume wrong=r;wrong.owner++;assert(u_resume_sync(&up,&wrong,6,now)==U_ERR);
 assert(u_resume_sync(&up,&r,10,now)==U_ERR);
 assert(!u_resume_sync(&up,&r,6,now));assert(up.lane[0].put==r.put[0]&&!up.lane[0].rx.len&&!up.lane[0].tx.len);
 /* Previously accepted PUT cannot be accepted twice. */
 assert(ml_exchange(&ml,owner,&m,sizeof m,&cp,now)==EINVAL);
}
int main(void){
 for(unsigned n=1;n<=MP_PEERS;n++){
  begin(n);
  for(unsigned k=0;k<20;k++){
   if(k==10)resume_boundary();
   for(unsigned i=0;i<n;i++){
    uint8_t p[44];size_t len=ip_packet(p,i,1,2);assert(!pending[i].n);
    assert(!cfg_remote_send(i,p,len,pending[i].bytes,sizeof pending[i].bytes,&pending[i].n));
   }
   for(unsigned i=0;i<80;i++)tick();
   for(unsigned i=0;i<n;i++)assert(rx[i]==k+1&&tx[i]==k+1);
  }
  /* A ciphertext labelled with the wrong peer cannot reach the native edge. */
  if(n>1){
   uint8_t p[44];size_t len=ip_packet(p,0,1,2),z=0;
   assert(!cfg_remote_send(0,p,len,pending[1].bytes,sizeof pending[1].bytes,&z));pending[1].n=z;
   uint64_t old=ml.channel.dropped;for(unsigned i=0;i<20;i++)tick();assert(ml.channel.dropped==old+1);drops++;
   assert(rx[0]==20&&rx[1]==20);
  }
  /* The former 240-second IPC test cap is not a lifetime restriction. */
  assert(!ml_poll(&ml,owner,now+240001));
  now+=240001;assert(!u_close(&up)&&ml_stopped(&ml));me_stop(&edge);
  assert(!gm.active&&!ml.channel.active);cfg_remote_close();cfg_close();
 }
 printf("RETAINED_CHANNEL_PIPELINE_PASS 1..5 peers, 300 TCP/UDP request/reply pairs via crypto, scheduler, IPC, user pump and Ethernet edge; %u wrong-label drops; no 240s lifetime cap\n",drops);
 return 0;
}
