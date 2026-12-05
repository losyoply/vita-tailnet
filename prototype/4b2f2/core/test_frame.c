#include "frame-if.h"
#define H 0x64400001u
#define A 0x64400002u
static struct vf_if f;static struct vt_ipc s;static struct vr_plan r;static struct cfg_event e;static struct vt_msg u;
static const uint8_t mac[6]={2,1,2,3,4,5},peer[6]={2,1,2,3,4,6};
static unsigned checks,injects,pulls,available;static int inject_error;
static uint8_t received[VF_MAX],outgoing[VF_MAX];static size_t received_len,outgoing_len;
extern int cfg_remote_init(unsigned,uint32_t,const uint8_t *);
extern void cfg_remote_close(void);
extern int cfg_remote_recv(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *,int *);
extern int cfg_remote_send(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *);
#define C(x) do{++checks;if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);}}while(0)
static int copy(void *d,const void *p,size_t n){memcpy(d,p,n);return 0;}static const struct vt_copy cp={copy,copy};
static int inject(void *ctx,const uint8_t *p,size_t n){(void)ctx;C(n<=VF_MAX);if(inject_error)return EIO;memcpy(received,p,n);received_len=n;++injects;return 0;}
static int pull(void *ctx,uint8_t *p,size_t cap,size_t *n){(void)ctx;if(!available)return EAGAIN;C(cap>=outgoing_len);memcpy(p,outgoing,outgoing_len);*n=outgoing_len;--available;++pulls;return 0;}
static const struct vf_io io={pull,inject,NULL};
static void req(unsigned op){memset(&u,0,sizeof u);u.abi=VT_ABI;u.op=op;u.session=s.session;}
static void take(void){req(VT_TAKE);C(vt_call(&s,42,1,&u,sizeof u,&cp)==0);}
static void push(const uint8_t *key,const uint8_t *p,size_t n){req(VT_PUSH);u.len=n;memcpy(u.key,key,32);memcpy(u.bytes,p,n);C(vt_call(&s,42,1,&u,sizeof u,&cp)==0);}
static void wr32(uint8_t *p,uint32_t x){for(unsigned i=0;i<4;i++)p[i]=x>>(24-i*8);}
static void packet(uint8_t *p,size_t n,uint32_t src,uint32_t dst,unsigned port){memset(p,0,n);p[0]=0x45;p[2]=n>>8;p[3]=n;p[8]=64;p[9]=17;wr32(p+12,src);wr32(p+16,dst);p[20]=4;p[21]=1;p[22]=port>>8;p[23]=port;p[24]=(n-20)>>8;p[25]=n-20;for(size_t i=28;i<n;i++)p[i]=i;unsigned sum=0;for(unsigned j=0;j<20;j+=2){sum+=((unsigned)p[j]<<8)|p[j+1];}while(sum>>16)sum=(sum&65535)+(sum>>16);p[10]=(~sum)>>8;p[11]=~sum;}
static void ethernet(size_t n,uint32_t src,uint32_t dst,unsigned port){memset(outgoing,0,sizeof outgoing);memcpy(outgoing,peer,6);memcpy(outgoing+6,mac,6);outgoing[12]=8;packet(outgoing+14,n,src,dst,port);outgoing_len=n+14;}
static void arpreq(uint32_t target){memset(outgoing,0,sizeof outgoing);memset(outgoing,255,6);memcpy(outgoing+6,mac,6);outgoing[12]=8;outgoing[13]=6;uint8_t *p=outgoing+14;p[1]=1;p[2]=8;p[4]=6;p[5]=4;p[7]=1;memcpy(p+8,mac,6);wr32(p+14,H);wr32(p+24,target);outgoing_len=42;}
int main(void){
 uint8_t key[32]={9},pub[32],remote_secret[32]={23},wire[MP_WIRE_MAX],ip[MP_MTU];size_t n;int kind;static struct mp_node tmp;struct cfg_snapshot snap={0};
 C(cfg_init(H,key,pub)==0);C(mp_init_key(&tmp,A,remote_secret)==0);snap.ip=H;snap.generation=1;snap.count=1;snap.peers[0].ip=A;memcpy(snap.peers[0].key,tmp.pub,32);mp_fini(&tmp);snap.peers[0].count=2;snap.peers[0].rules[0]=(struct mp_rule){MP_IN,17,1026};snap.peers[0].rules[1]=(struct mp_rule){MP_OUT,17,1026};
 C(cfg_apply(&snap)==0);C(cfg_enable(1)==0);C(vt_bind(&s,42,1)==0);C(vt_online(&s,1)==0);
 r=(struct vr_plan){.pending={{A,H,7,1}},.count=1,.owner=1,.ready=1};C(vf_start(&f,&r,&s,H,8,mac,peer)==EACCES);C(vf_start(&f,&r,&s,H,7,mac,mac)==EACCES);C(vf_start(&f,&r,&s,H,7,mac,peer)==0);
 arpreq(A);C(vf_output(&f,&r,&s,outgoing,42,&io)==0);C(received_len==42&&!memcmp(received,mac,6)&&!memcmp(received+6,peer,6)&&received[21]==2&&received[31]==2&&received[41]==1);
 unsigned before=injects;arpreq(H);C(vf_output(&f,&r,&s,outgoing,42,&io)==EACCES);arpreq(0x08080808);C(vf_output(&f,&r,&s,outgoing,42,&io)==EACCES);arpreq(A);outgoing[22]^=1;C(vf_output(&f,&r,&s,outgoing,42,&io)==EACCES);arpreq(A);outgoing[28]=0;C(vf_output(&f,&r,&s,outgoing,42,&io)==EACCES);C(injects==before);
 arpreq(A);for(size_t k=0;k<42;k++){C(vf_output(&f,&r,&s,outgoing,k,&io)!=0);}C(injects==before);inject_error=1;C(vf_output(&f,&r,&s,outgoing,42,&io)==EIO);inject_error=0;
 puts("PASS: ARP only exact configured peers, invalid/spoofed/truncated requests and injection failure");
 C(cfg_remote_init(0,A,remote_secret)==0);C(cfg_poll_wire(A,cfg_epoch(),&e)==0);C(vt_kernel_tx(&s,&e)==0);take();C(cfg_remote_recv(0,u.bytes,u.len,wire,sizeof wire,&n,&kind)==0&&kind==1);
 push(snap.peers[0].key,wire,n);C(vf_receive(&f,&r,&s,&io)==0);take();C(cfg_remote_recv(0,u.bytes,u.len,wire,sizeof wire,&n,&kind)==0&&kind==0);
 const size_t sizes[]={28,29,32,46,100,511,1420};
 for(unsigned i=0;i<sizeof sizes/sizeof sizes[0];i++){
   size_t len=sizes[i];ethernet(len,H,A,1026);size_t ethlen=outgoing_len;if(ethlen<60)ethlen=60;
   C(vf_output(&f,&r,&s,outgoing,ethlen,&io)==0);take();C(cfg_remote_recv(0,u.bytes,u.len,wire,sizeof wire,&n,&kind)==0&&kind==2&&n==len&&!memcmp(wire,outgoing+14,n));
   packet(ip,len,A,H,1026);C(cfg_remote_send(0,ip,len,wire,sizeof wire,&n)==0);push(snap.peers[0].key,wire,n);C(vf_receive(&f,&r,&s,&io)==0);C(received_len==len+14&&!memcmp(received,mac,6)&&!memcmp(received+6,peer,6)&&received[12]==8&&!memcmp(received+14,ip,len));
 }
 puts("PASS: real WireGuard handshake and 14 bidirectional IPv4 packets, Ethernet padding and MTU 1420");
 ethernet(32,H,A,1027);C(vf_output(&f,&r,&s,outgoing,outgoing_len,&io)==EACCES);ethernet(32,A,H,1026);C(vf_output(&f,&r,&s,outgoing,outgoing_len,&io)==EACCES);ethernet(32,H,0x08080808,1026);C(vf_output(&f,&r,&s,outgoing,outgoing_len,&io)==EACCES);ethernet(32,H,A,1026);outgoing[13]=0xdd;C(vf_output(&f,&r,&s,outgoing,outgoing_len,&io)==EINVAL);ethernet(32,H,A,1026);outgoing[17]=99;C(vf_output(&f,&r,&s,outgoing,outgoing_len,&io)==EACCES);
 ethernet(32,H,A,1026);available=12;unsigned processed;C(vf_drain(&f,&r,&s,&io,&processed)==0&&processed==4&&pulls==4);C(vf_drain(&f,&r,&s,&io,&processed)==0&&processed==4&&pulls==8);C(vf_drain(&f,&r,&s,&io,&processed)==ENOSPC&&processed==0&&available==4);
 packet(ip,32,A,H,1026);C(cfg_remote_send(0,ip,32,wire,sizeof wire,&n)==0);push(snap.peers[0].key,wire,n);C(vf_receive(&f,&r,&s,&io)==ENOSPC&&s.rx.count==1);
 take();C(vf_receive(&f,&r,&s,&io)==0&&s.rx.count==0);while(s.tx.count){take();}C(vf_drain(&f,&r,&s,&io,&processed)==0&&processed==4&&available==0);while(s.tx.count){take();}
 puts("PASS: policy/route/MAC/length rejection, four-frame batch and IPC backpressure");
 C(cfg_sleep(1)==0);before=injects;C(vf_receive(&f,&r,&s,&io)==ECANCELED);C(vf_output(&f,&r,&s,outgoing,outgoing_len,&io)==ECANCELED);C(!f.enabled&&!s.online&&injects==before);C(cfg_sleep(0)==0);C(vt_online(&s,1)==0);C(vf_start(&f,&r,&s,H,7,mac,peer)==0);
 C(cfg_poll_wire(A,cfg_epoch(),&e)==0&&e.kind==MC_WIRE);C(vt_kernel_tx(&s,&e)==0);push(snap.peers[0].key,e.bytes,e.len);C(s.tx.count==1&&s.rx.count==1);r.ready=0;C(vf_drain(&f,&r,&s,&io,&processed)==ECANCELED&&processed==0);C(!f.enabled&&!s.online&&!s.rx.count&&!s.tx.count);
 struct vf_driver d;C(vf_driver_prepare(&d,0,1,mac)==EACCES);C(vf_driver_prepare(&d,1,0,mac)==EACCES);C(vf_driver_prepare(&d,1,1,mac)==0&&d.desc[0x16]==5&&d.desc[0x19]==1500&&!memcmp(&d.desc[0x17],mac,6));d.flags=VF_LINK|VF_CHANGED|VF_KICK;C(vf_driver_flags(&d)==7&&vf_driver_flags(&d)==VF_LINK);
 cfg_remote_close();vt_release(&s);cfg_close();puts("PASS: sleep/route invalidation, guarded descriptor layout and atomic event flags");printf("frame interface: %u checks passed, 0 failed\n",checks);return 0;
}
