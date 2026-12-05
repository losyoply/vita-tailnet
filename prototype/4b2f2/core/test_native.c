#include "native-if.h"
static unsigned checks;
#define C(x) do{++checks;if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);}}while(0)
struct fake {struct vf_driver *d;int attach_error,identity_error,bad_id,mtu_error,read_error,write_error,alloc_error,publish_error,signal_error;unsigned attaches,allocs,frees,publishes,signals,mtus,queued;int held;size_t len;uint8_t bytes[VF_MAX];};
static int att(void *c,struct vf_driver *d){struct fake *f=c;f->d=d;++f->attaches;return f->attach_error;}
static int identity(void *c,struct vn_identity *id){struct fake *f=c;if(f->identity_error)return EIO;id->index=f->bad_id==1?0:7;id->descriptor=(uintptr_t)f->d->desc;memcpy(id->mac,&f->d->desc[0x17],6);if(f->bad_id==2)id->descriptor++;if(f->bad_id==3)id->mac[5]^=1;return 0;}
static int mtu(void *c,unsigned m){struct fake *f=c;C(m==MP_MTU);++f->mtus;return f->mtu_error;}
static int deq(void *c,void **p){struct fake *f=c;C(!f->held);if(!f->queued)return EAGAIN;--f->queued;f->held=1;*p=f;return 0;}
static int rd(void *c,void *p,uint8_t *b,size_t cap,size_t *n){struct fake *f=c;C(p==f&&f->held);if(f->read_error){memset(b,0xcc,cap);return EIO;}*n=f->len;if(*n<=cap)memcpy(b,f->bytes,*n);return 0;}
static int alloc(void *c,size_t n,void **p){struct fake *f=c;C(!f->held&&n<=VF_MAX);if(f->alloc_error)return ENOMEM;f->held=1;++f->allocs;*p=f;return 0;}
static int wr(void *c,void *p,const uint8_t *b,size_t n){struct fake *f=c;C(p==f&&f->held);if(f->write_error)return EIO;memcpy(f->bytes,b,n);f->len=n;return 0;}
static void release(void *c,void *p){struct fake *f=c;C(p==f&&f->held);f->held=0;++f->frees;}
static int publish(void *c,void *p){struct fake *f=c;C(p==f&&f->held);f->held=0;++f->publishes;return f->publish_error;}
static int signal(void *c){struct fake *f=c;C(!f->held);++f->signals;return f->signal_error;}
static struct vn_ops ops(struct fake *f){return (struct vn_ops){att,identity,mtu,deq,rd,alloc,wr,release,publish,signal,f};}
static int zero(const uint8_t *p,size_t n){for(size_t i=0;i<n;i++)if(p[i])return 0;return 1;}
int main(void){
 static struct vn v,failed;static struct fake f,g;struct vn_ops o=ops(&f),bad=ops(&g);const uint8_t mac[6]={2,1,2,3,4,5};uint8_t frame[VF_MAX];size_t n;
 C(vn_can_unload(&v));C(vn_attach(&v,&o,0,1,mac)==EACCES);C(vn_attach(&v,&o,1,0,mac)==EACCES);C(f.attaches==0&&vn_can_unload(&v));g.attach_error=EIO;C(vn_attach(&failed,&bad,1,1,mac)==EIO);C(!vn_can_unload(&failed));C(vn_identify(&failed)==EACCES);C(vn_attach(&failed,&bad,1,1,mac)==EBUSY);C(g.attaches==1);
 C(vn_attach(&v,&o,1,1,mac)==0&&!vn_can_unload(&v));C(vn_start(&v)==EACCES);C(vn_attach(&v,&o,1,1,mac)==EBUSY);f.identity_error=1;C(vn_identify(&v)==EIO);f.identity_error=0;for(int i=1;i<=3;i++){f.bad_id=i;C(vn_identify(&v)==EACCES&&v.state==VN_PINNED);}f.bad_id=0;C(vn_identify(&v)==0&&v.id.index==7);f.bad_id=2;C(vn_start(&v)==EACCES&&f.mtus==0);f.bad_id=0;C(vn_identify(&v)==0);f.mtu_error=EIO;C(vn_start(&v)==EIO&&v.state==VN_IDENTIFIED);f.mtu_error=0;C(vn_start(&v)==0&&v.state==VN_RUNNING);
 puts("PASS: guarded attach, ambiguous failure pinned, identity match, MTU and no unload after attach");
 C(vn_pull(&v,frame,sizeof frame,&n)==EAGAIN&&n==0);f.queued=1;f.len=42;memset(f.bytes,0x17,42);C(vn_pull(&v,frame,sizeof frame,&n)==0&&n==42&&frame[41]==0x17&&f.frees==1&&!f.held);
 f.queued=1;f.read_error=1;C(vn_pull(&v,frame,sizeof frame,&n)==EIO&&n==0&&zero(frame,sizeof frame)&&f.frees==2);f.read_error=0;
 f.queued=1;f.len=VF_MAX+1;C(vn_pull(&v,frame,sizeof frame,&n)==EINVAL&&n==0&&f.frees==3);f.queued=1;f.len=13;C(vn_pull(&v,frame,sizeof frame,&n)==EINVAL&&f.frees==4);
 memset(frame,0x42,42);f.alloc_error=1;C(vn_inject(&v,frame,42)==ENOMEM&&f.frees==4);f.alloc_error=0;f.write_error=1;C(vn_inject(&v,frame,42)==EIO&&f.frees==5&&!f.held);f.write_error=0;
 f.publish_error=EIO;C(vn_inject(&v,frame,42)==EIO&&f.publishes==1&&f.frees==5&&!f.held);f.publish_error=0;f.signal_error=EIO;C(vn_inject(&v,frame,42)==EIO&&v.pending_signal&&f.publishes==2&&f.frees==5);f.signal_error=0;C(vn_flush_signal(&v)==0&&!v.pending_signal&&f.publishes==2);C(vn_inject(&v,frame,42)==0&&f.len==42&&!memcmp(f.bytes,frame,42));
 vn_stop(&v);C(!vn_can_unload(&v)&&v.state==VN_IDENTIFIED);C(vn_pull(&v,frame,sizeof frame,&n)==ECANCELED);C(vn_inject(&v,frame,42)==ECANCELED);C(vn_flush_signal(&v)==ECANCELED);C(vn_start(&v)==0);vn_stop(&v);C(f.attaches==1&&!f.held);
 puts("PASS: packet leases freed exactly once before handoff; no free after publish; signal retry and stop gates");
 struct vr_entry e={0x64400002,0x64400001,7,1};uint8_t msg[VR_MSG_SIZE];C(vr_message(&e,1,17,msg)==0);msg[3]=4;msg[4]=7;msg[16]=42;C(vn_route_read(msg,sizeof msg,17,42,&e)==VN_ROUTE_TUPLE);e.owner=99;C(vn_route_read(msg,sizeof msg,17,42,&e)==VN_ROUTE_TUPLE); /* no ownership encoded */
 C(vn_route_read(msg,sizeof msg,18,42,&e)==VN_ROUTE_UNCERTAIN);C(vn_route_read(msg,sizeof msg,17,43,&e)==VN_ROUTE_UNCERTAIN);for(unsigned i=0;i<sizeof msg;i++)C(vn_route_read(msg,i,17,42,&e)==VN_ROUTE_UNCERTAIN);
 msg[4]=8;C(vn_route_read(msg,sizeof msg,17,42,&e)==VN_ROUTE_OTHER);msg[4]=7;msg[115]=0;C(vn_route_read(msg,sizeof msg,17,42,&e)==VN_ROUTE_OTHER);msg[115]=255;msg[8]|=2;C(vn_route_read(msg,sizeof msg,17,42,&e)==VN_ROUTE_OTHER);msg[8]&=~2;msg[76]=255;C(vn_route_read(msg,sizeof msg,17,42,&e)==VN_ROUTE_UNCERTAIN);msg[76]=16;msg[12]=3;C(vn_route_read(msg,sizeof msg,17,42,&e)==VN_ROUTE_UNCERTAIN);msg[12]=7;msg[24]=3;C(vn_route_read(msg,sizeof msg,17,42,&e)==VN_ROUTE_UNCERTAIN);
 puts("PASS: strict route readback tuple classification, malformed replies and ownership ambiguity");
 printf("native boundary: %u checks passed, 0 failed\n",checks);return 0;
}
