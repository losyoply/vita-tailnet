#include "ipc.h"
static struct vt_ipc s;
static struct vt_msg u,v;
static struct cfg_event e;
static unsigned checks,copies_in,copies_out;
static int fail_in,fail_out;
extern int cfg_remote_init(unsigned,uint32_t,const uint8_t *);
extern void cfg_remote_close(void);
extern int cfg_remote_recv(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *,int *);
extern int cfg_remote_send(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *);
#define C(x) do{++checks;if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);}}while(0)
static int in(void *d,const void *p,size_t n){++copies_in;if(fail_in){memcpy(d,p,16);return 1;}memcpy(d,p,n);return 0;}
static int out(void *d,const void *p,size_t n){++copies_out;if(fail_out){memcpy(d,p,16);return 1;}memcpy(d,p,n);return 0;}
static const struct vt_copy cp={in,out};
static int zero(const void *p,size_t n){const uint8_t *b=p;for(size_t i=0;i<n;i++)if(b[i])return 0;return 1;}
static void req(unsigned op,uint64_t session){memset(&u,0,sizeof u);u.abi=VT_ABI;u.op=op;u.session=session;}
static int call(void){int rc=vt_call(&s,42,1,&u,sizeof u,&cp);C(zero(&s.scratch,sizeof s.scratch));return rc;}
static void pushreq(uint64_t session,unsigned tag){req(VT_PUSH,session);u.len=32;u.key[0]=1;u.bytes[0]=4;u.bytes[31]=tag;memset(u.bytes+32,0xaa,sizeof u.bytes-32);}
int main(void){
    uint8_t key[32]={9},pub[32];struct cfg_snapshot snap={0};
    uint8_t peer_secret[32]={23};static struct mp_node tmp;
    C(sizeof u==1520);C(vt_bind(&s,42,0)==EACCES);C(vt_bind(&s,0,1)==EACCES);C(vt_bind(&s,42,1)==0);C(vt_bind(&s,43,1)==EBUSY);
    req(VT_STATUS,0);C(vt_call(&s,43,1,&u,sizeof u,&cp)==EACCES);C(vt_call(&s,42,0,&u,sizeof u,&cp)==EACCES);C(copies_in==0&&copies_out==0);
    C(vt_call(&s,42,1,&u,sizeof u-1,&cp)==EINVAL);C(vt_call(&s,42,1,NULL,sizeof u,&cp)==EINVAL);C(copies_in==0);
    C(vt_online(&s,1)==ECANCELED);C(call()==0&&u.len==0&&u.session==s.session);C(zero(u.key,sizeof u.key)&&zero(u.bytes,sizeof u.bytes));
    C(cfg_init(0x64400001,key,pub)==0);snap.generation=1;snap.ip=0x64400001;snap.count=1;snap.peers[0].ip=0x64400002;
    C(mp_init_key(&tmp,0x64400002,peer_secret)==0);memcpy(snap.peers[0].key,tmp.pub,32);mp_fini(&tmp);
    snap.peers[0].count=2;snap.peers[0].rules[0]=(struct mp_rule){MP_IN,17,1026};snap.peers[0].rules[1]=(struct mp_rule){MP_OUT,17,1026};
    C(cfg_apply(&snap)==0);C(cfg_enable(1)==0);C(vt_online(&s,1)==0);uint64_t session=s.session;
    req(VT_STATUS,0);C(call()==0&&u.len==1&&u.session==session);
    pushreq(session-1,0);C(call()==ESTALE);pushreq(session,0);u.abi=2;C(call()==EINVAL);pushreq(session,0);u.reserved=1;C(call()==EINVAL);pushreq(session,0);u.reserved64=1;C(call()==EINVAL);
    pushreq(session,0);u.len=MP_WIRE_MAX+1;C(call()==EINVAL);pushreq(session,0);u.bytes[1]=1;C(call()==EINVAL);pushreq(session,0);u.bytes[0]=1;C(call()==EINVAL);pushreq(session,0);memset(u.key,0,32);C(call()==EINVAL);
    pushreq(session,0);fail_in=1;C(call()==EFAULT);fail_in=0;C(s.rx.count==0);
    puts("PASS: owner/title gate before copy, exact ABI, reserved fields, stale session and partial copy-in rejection");
    for(unsigned round=0;round<12;round++){
        for(unsigned i=0;i<VT_CAP;i++){pushreq(session,i);C(call()==0);}
        pushreq(session,99);C(call()==ENOSPC);
        for(unsigned i=0;i<VT_CAP;i++){C(vt_kernel_rx(&s,&v)==0);C(v.bytes[31]==i&&v.len==32&&v.session==session);C(zero(v.bytes+32,sizeof v.bytes-32));}
        C(vt_kernel_rx(&s,&v)==EAGAIN&&zero(&v,sizeof v));
    }
    /* Real C manager handshake event, exported only as encrypted wire. */
    C(cfg_poll_wire(0x64400002,cfg_epoch(),&e)==0&&e.kind==MC_WIRE&&e.len==148);C(vt_kernel_tx(&s,&e)==0);
    req(VT_TAKE,session);fail_out=1;C(call()==EFAULT&&s.tx.count==1);fail_out=0;req(VT_TAKE,session);C(call()==0&&u.len==e.len&&!memcmp(u.bytes,e.bytes,e.len));C(zero(u.bytes+u.len,sizeof u.bytes-u.len));
    req(VT_TAKE,session);C(call()==EAGAIN);
    /* Deliver the saved genuine initiation to another C node, then move its
     * response and the confirmation through both IPC queues. */
    C(cfg_remote_init(0,0x64400002,peer_secret)==0);
    uint8_t wire[MP_WIRE_MAX];size_t n=0;int kind=0;
    C(cfg_remote_recv(0,e.bytes,e.len,wire,sizeof wire,&n,&kind)==0&&kind==1&&n==92);
    req(VT_PUSH,session);u.len=n;memcpy(u.key,snap.peers[0].key,32);memcpy(u.bytes,wire,n);C(call()==0);C(vt_kernel_rx(&s,&v)==0);
    C(cfg_receive_wire(v.key,v.bytes,v.len,cfg_epoch(),&e)==0&&e.kind==MC_WIRE&&e.len==32);C(vt_kernel_tx(&s,&e)==0);
    req(VT_TAKE,session);C(call()==0);C(cfg_remote_recv(0,u.bytes,u.len,wire,sizeof wire,&n,&kind)==0&&kind==0);
    uint8_t ip[32]={0};ip[0]=0x45;ip[3]=32;ip[8]=64;ip[9]=17;ip[12]=100;ip[13]=64;ip[15]=2;ip[16]=100;ip[17]=64;ip[19]=1;ip[20]=4;ip[21]=1;ip[22]=4;ip[23]=2;ip[25]=12;ip[31]=77;
    unsigned sum=0;for(unsigned j=0;j<20;j+=2){sum+=((unsigned)ip[j]<<8)|ip[j+1];}while(sum>>16)sum=(sum&65535)+(sum>>16);ip[10]=(~sum)>>8;ip[11]=~sum;
    C(cfg_remote_send(0,ip,sizeof ip,wire,sizeof wire,&n)==0);req(VT_PUSH,session);u.len=n;memcpy(u.key,snap.peers[0].key,32);memcpy(u.bytes,wire,n);C(call()==0);C(vt_kernel_rx(&s,&v)==0);
    C(cfg_receive_wire(v.key,v.bytes,v.len,cfg_epoch(),&e)==0&&e.kind==MC_IP&&e.len==sizeof ip&&!memcmp(e.bytes,ip,sizeof ip));C(vt_kernel_tx(&s,&e)==EACCES);
    /* Another real encrypted data frame goes from kernel to the remote. */
    ip[15]=1;ip[19]=2; /* swapping IPs preserves IPv4 checksum */
    C(cfg_send_ip(ip,sizeof ip,cfg_epoch(),&e)==0&&e.kind==MC_WIRE);C(vt_kernel_tx(&s,&e)==0);req(VT_TAKE,session);C(call()==0);
    C(cfg_remote_recv(0,u.bytes,u.len,wire,sizeof wire,&n,&kind)==0&&kind==2&&n==sizeof ip&&!memcmp(wire,ip,n));cfg_remote_close();
    puts("PASS: actual two-node handshake and bidirectional encrypted IP via IPC; inbound plaintext stays in kernel fixture");
    e.kind=MC_IP;C(vt_kernel_tx(&s,&e)==EACCES);e.kind=MC_WIRE;e.epoch--;C(vt_kernel_tx(&s,&e)==EACCES);e.epoch=cfg_epoch();
    for(unsigned i=0;i<VT_CAP;i++){C(vt_kernel_tx(&s,&e)==0);}
    C(vt_kernel_tx(&s,&e)==ENOSPC);
    puts("PASS: bounded FIFO and zeroed tails, real Noise handshake TX, copy-out retry, no plaintext event export");
    pushreq(session,5);C(call()==0);C(cfg_sleep(1)==0);req(VT_TAKE,session);C(call()==ECANCELED);C(zero(&s.rx,sizeof s.rx)&&zero(&s.tx,sizeof s.tx));
    C(cfg_sleep(0)==0);C(vt_online(&s,1)==0);C(s.session!=session);pushreq(session,6);C(call()==ESTALE);session=s.session;
    pushreq(session,7);C(call()==0);snap.generation=2;C(cfg_apply(&snap)==0);C(vt_kernel_rx(&s,&v)==ECANCELED);C(zero(&s.rx,sizeof s.rx));C(vt_online(&s,1)==0);C(s.session!=session);session=s.session;
    vt_release(&s);C(s.owner==0&&!s.online);C(vt_bind(&s,43,1)==0);C(vt_online(&s,1)==0);C(s.session!=session);req(VT_STATUS,0);C(call()==EACCES);C(vt_call(&s,43,1,&u,sizeof u,&cp)==0);
    vt_release(&s);s.session=UINT64_MAX;C(vt_bind(&s,42,1)==EOVERFLOW);C(!s.owner&&!s.online);cfg_close();
    puts("PASS: sleep, policy update, owner replacement, session exhaustion and teardown fail closed");
    printf("IPC: %u checks passed, 0 failed; host service %zu bytes\n",checks,sizeof s);return 0;
}
