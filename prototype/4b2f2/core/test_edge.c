#include "native-edge.h"
#define H 0x64400001u
#define A 0x64400002u
#define PORT 1026u
static unsigned checks;
#define C(x) do{++checks;if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);}}while(0)
static struct native_edge edge,successor;
static struct vt_ipc ipc;
static struct vr_plan routes;
static struct cfg_event event;
static struct vt_msg msg;
static struct mp_node remote_pub;
static const uint8_t mac[]={2,0x56,0x54,0x28,1,1},peer[]={2,0x56,0x54,0x28,2,1};
static uint8_t tx[VF_MAX],rx[VF_MAX],wire[MP_WIRE_MAX],plain[MP_WIRE_MAX];
static size_t txlen,rxlen;
static unsigned queued,pulls,injects;
static int pull_fail,inject_fail;
extern int cfg_remote_init(unsigned,uint32_t,const uint8_t *);
extern void cfg_remote_close(void);
extern int cfg_remote_recv(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *,int *);
extern int cfg_remote_send(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *);
static int copy(void *d,const void *p,size_t n){memcpy(d,p,n);return 0;}
static const struct vt_copy cp={copy,copy};
static int mock_pull(void *ctx,uint8_t *p,size_t cap,size_t *n){
 (void)ctx;++pulls;if(pull_fail){memset(p,0xcc,cap);*n=cap;return EIO;}
 if(!queued)return EAGAIN;
 C(txlen<=cap);memcpy(p,tx,txlen);*n=txlen;--queued;return 0;
}
static int mock_inject(void *ctx,const uint8_t *p,size_t n){
 (void)ctx;++injects;C(n>=64&&n<=VF_MAX);
 if(inject_fail)return EIO;
 memcpy(rx,p,n);rxlen=n;return 0;
}
static const struct edge_ops ops={mock_pull,mock_inject,NULL};
static void req(unsigned op){memset(&msg,0,sizeof msg);msg.abi=VT_ABI;msg.op=op;msg.session=ipc.session;}
static void take(void){req(VT_TAKE);C(vt_call(&ipc,42,1,&msg,sizeof msg,&cp)==0);}
static void push(const uint8_t *key,const uint8_t *p,size_t n){req(VT_PUSH);msg.len=n;memcpy(msg.key,key,32);memcpy(msg.bytes,p,n);C(vt_call(&ipc,42,1,&msg,sizeof msg,&cp)==0);}
static void w32(uint8_t *p,uint32_t x){for(unsigned i=0;i<4;i++)p[i]=x>>(24-8*i);}
static void ip(uint8_t *p,size_t n,uint32_t src,uint32_t dst,unsigned port,unsigned tag){
 memset(p,0,n);p[0]=0x45;p[2]=n>>8;p[3]=n;p[8]=64;p[9]=17;
 w32(p+12,src);w32(p+16,dst);p[20]=4;p[21]=1;p[22]=port>>8;p[23]=port;p[24]=(n-20)>>8;p[25]=n-20;
 for(size_t i=28;i<n;i++)p[i]=(uint8_t)(i*17u+tag*29u);
 unsigned sum=0;for(unsigned i=0;i<20;i+=2)sum+=((unsigned)p[i]<<8)|p[i+1];while(sum>>16)sum=(sum&65535)+(sum>>16);p[10]=(~sum)>>8;p[11]=~sum;
}
static void frame(size_t n,unsigned tag,unsigned port){
 memset(tx,0,sizeof tx);memcpy(tx,peer,6);memcpy(tx+6,mac,6);tx[12]=8;ip(tx+14,n,H,A,port,tag);txlen=n+14;if(txlen<64)txlen=64;queued=1;
}
static void arp(void){
 memset(tx,0,sizeof tx);memset(tx,255,6);memcpy(tx+6,mac,6);tx[12]=8;tx[13]=6;uint8_t *p=tx+14;p[1]=1;p[2]=8;p[4]=6;p[5]=4;p[7]=1;memcpy(p+8,mac,6);w32(p+14,H);w32(p+24,A);txlen=64;queued=1;
}
static int zero(const uint8_t *p,size_t n){for(size_t i=0;i<n;i++)if(p[i])return 0;return 1;}
int main(void){
 const uint8_t secret[32]={9},remote_secret[32]={23};uint8_t pub[32];struct cfg_snapshot snap={0};size_t n;int kind;unsigned processed;
 C(cfg_init(H,secret,pub)==0);C(mp_init_key(&remote_pub,A,remote_secret)==0);
 snap.ip=H;snap.generation=1;snap.count=1;snap.peers[0].ip=A;memcpy(snap.peers[0].key,remote_pub.pub,32);mp_fini(&remote_pub);
 snap.peers[0].count=2;snap.peers[0].rules[0]=(struct mp_rule){MP_IN,17,PORT};snap.peers[0].rules[1]=(struct mp_rule){MP_OUT,17,PORT};
 C(cfg_apply(&snap)==0);C(cfg_enable(1)==0);C(vt_bind(&ipc,42,1)==0);C(vt_online(&ipc,1)==0);
 routes=(struct vr_plan){.pending={{A,H,4,1}},.count=1,.owner=1,.ready=1};
 C(edge_start(&edge,&ops,&routes,&ipc,H,5,mac,peer)==EACCES);C(edge_start(&edge,&ops,&routes,&ipc,H,4,mac,peer)==0);
 arp();C(edge_drain(&edge,&routes,&ipc,&processed)==0&&processed==1);C(rxlen==64&&rx[13]==6&&rx[21]==2&&zero(rx+42,22));
 C(cfg_remote_init(0,A,remote_secret)==0);C(cfg_poll_wire(A,cfg_epoch(),&event)==0);C(vt_kernel_tx(&ipc,&event)==0);take();
 C(cfg_remote_recv(0,msg.bytes,msg.len,wire,sizeof wire,&n,&kind)==0&&kind==1);push(snap.peers[0].key,wire,n);C(edge_receive(&edge,&routes,&ipc)==0);take();C(cfg_remote_recv(0,msg.bytes,msg.len,wire,sizeof wire,&n,&kind)==0&&kind==0);
 const size_t sizes[]={50,114,242,498,1010,1420};
 size_t bytes=0;
 for(unsigned i=0;i<12;i++){
  size_t len=sizes[i%6];frame(len,i,PORT);C(edge_drain(&edge,&routes,&ipc,&processed)==0&&processed==1);take();
  C(cfg_remote_recv(0,msg.bytes,msg.len,plain,sizeof plain,&n,&kind)==0&&kind==2&&n==len&&!memcmp(plain,tx+14,len));
  ip(plain,len,A,H,PORT,i+100);C(cfg_remote_send(0,plain,len,wire,sizeof wire,&n)==0);push(snap.peers[0].key,wire,n);
  C(edge_receive(&edge,&routes,&ipc)==0);C(rxlen==len+14&&!memcmp(rx,mac,6)&&!memcmp(rx+6,peer,6)&&!memcmp(rx+14,plain,len));bytes+=len-28;
 }
 ip(plain,28,A,H,PORT,200);C(cfg_remote_send(0,plain,28,wire,sizeof wire,&n)==0);push(snap.peers[0].key,wire,n);C(edge_receive(&edge,&routes,&ipc)==0&&rxlen==64&&zero(rx+42,22));
 unsigned prior=injects;push(snap.peers[0].key,wire,n);C(edge_receive(&edge,&routes,&ipc)!=0&&injects==prior&&edge.started);
 frame(50,99,PORT+1);C(edge_drain(&edge,&routes,&ipc,&processed)==0&&processed==1&&ipc.tx.count==0&&edge.started);
 printf("PASS: 12 encrypted roundtrips, %zu UDP bytes each direction; short-frame padding, replay/policy rejection\n",bytes);
 /* Wire packet already authenticated; ambiguous native publish failure
    must stop the session and never try the same injection again. */
 ip(plain,50,A,H,PORT,201);C(cfg_remote_send(0,plain,50,wire,sizeof wire,&n)==0);push(snap.peers[0].key,wire,n);
 inject_fail=1;prior=injects;C(edge_receive(&edge,&routes,&ipc)==ECANCELED&&injects==prior+1&&edge.fault&&!edge.started&&!ipc.online&&!ipc.rx.count&&!ipc.tx.count);
 C(edge_receive(&edge,&routes,&ipc)==ECANCELED&&injects==prior+1);C(edge_start(&edge,&ops,&routes,&ipc,H,4,mac,peer)==EBUSY);
 inject_fail=0;C(vt_online(&ipc,1)==0);C(edge_start(&successor,&ops,&routes,&ipc,H,4,mac,peer)==0);
 edge_stop(&edge,&ipc);C(ipc.online&&successor.started);
 pull_fail=1;prior=pulls;C(edge_drain(&successor,&routes,&ipc,&processed)==ECANCELED&&pulls==prior+1&&successor.fault&&!successor.started&&!ipc.online);
 C(edge_drain(&successor,&routes,&ipc,&processed)==ECANCELED&&pulls==prior+1);
 cfg_remote_close();vt_release(&ipc);cfg_close();printf("PASS: fatal native errors latch, queue wipe, no retry, successor isolation; %u checks\n",checks);return 0;
}
