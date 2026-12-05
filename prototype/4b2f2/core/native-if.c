#include "native-if.h"
static int complete(const struct vn_ops *o){return o&&o->attach&&o->identify&&o->mtu&&o->dequeue&&o->read&&o->alloc&&o->write&&o->free&&o->publish&&o->signal;}
int vn_attach(struct vn *v,const struct vn_ops *o,int fw,int layout,const uint8_t mac[6]){
 if(v->state!=VN_NEW)return EBUSY;
 if(!complete(o))return EINVAL;
 int rc=vf_driver_prepare(&v->driver,fw,layout,mac);if(rc)return rc;
 v->ops=o;v->state=VN_PINNED; /* irreversible before call: failure may be partial */
 rc=o->attach(o->ctx,&v->driver);v->attach_ok=(rc==0);return rc;
}
int vn_identify(struct vn *v){
 if(v->state!=VN_PINNED&&v->state!=VN_IDENTIFIED)return EBUSY;
 if(!v->attach_ok)return EACCES;
 struct vn_identity id={0};v->state=VN_PINNED;memset(&v->id,0,sizeof v->id);
 int rc=v->ops->identify(v->ops->ctx,&id);if(rc)return rc;
 if(!id.index||id.descriptor!=(uintptr_t)v->driver.desc||memcmp(id.mac,&v->driver.desc[0x17],6))return EACCES;
 v->id=id;v->state=VN_IDENTIFIED;return 0;
}
int vn_start(struct vn *v){
 if(v->state!=VN_IDENTIFIED)return EACCES;
 /* Recheck identity immediately before setting MTU. */
 int rc=vn_identify(v);if(rc)return rc;
 rc=v->ops->mtu(v->ops->ctx,MP_MTU);if(rc)return rc;
 v->state=VN_RUNNING;return 0;
}
void vn_stop(struct vn *v){if(v->state==VN_RUNNING)v->state=VN_IDENTIFIED;v->pending_signal=0;}
int vn_can_unload(const struct vn *v){return v->state==VN_NEW;}
int vn_pull(void *ctx,uint8_t *out,size_t cap,size_t *len){
 struct vn *v=ctx;*len=0;if(v->state!=VN_RUNNING)return ECANCELED;
 if(!out||cap<14||cap>VF_MAX)return EINVAL;
 void *pkt=NULL;int rc=v->ops->dequeue(v->ops->ctx,&pkt);if(rc)return rc;
 if(!pkt)return EIO;
 size_t n=0;rc=v->ops->read(v->ops->ctx,pkt,out,cap,&n);v->ops->free(v->ops->ctx,pkt);
 if(rc||n<14||n>cap){explicit_bzero(out,cap);return rc?rc:EINVAL;}
 *len=n;return 0;
}
int vn_flush_signal(struct vn *v){if(v->state!=VN_RUNNING)return ECANCELED;if(!v->pending_signal)return 0;int rc=v->ops->signal(v->ops->ctx);if(!rc)v->pending_signal=0;return rc;}
int vn_inject(void *ctx,const uint8_t *p,size_t len){
 struct vn *v=ctx;if(v->state!=VN_RUNNING)return ECANCELED;
 if(!p||len<14||len>VF_MAX)return EINVAL;
 void *pkt=NULL;int rc=v->ops->alloc(v->ops->ctx,len,&pkt);if(rc)return rc;if(!pkt)return ENOMEM;
 rc=v->ops->write(v->ops->ctx,pkt,p,len);if(rc){v->ops->free(v->ops->ctx,pkt);return rc;}
 rc=v->ops->publish(v->ops->ctx,pkt); /* never free after handoff */
 v->pending_signal=1;int sr=vn_flush_signal(v);return rc?rc:sr;
}
static uint32_t le(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static uint32_t be(const uint8_t *p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
enum vn_route_match vn_route_read(const uint8_t *p,size_t n,uint32_t seq,uint32_t pid,const struct vr_entry *e){
 if(!e||!seq||!pid||vr_ack(p,n,4,seq,pid))return VN_ROUTE_UNCERTAIN;
 uint32_t bits=le(p+12),flags=le(p+8);unsigned index=p[4]|(unsigned)p[5]<<8;
 if(bits&~255u)return VN_ROUTE_UNCERTAIN;
 uint32_t addr[8]={0};unsigned seen=0;size_t off=76;
 for(unsigned i=0;i<8;i++)if(bits&(1u<<i)){
  if(off>=n)return VN_ROUTE_UNCERTAIN;
  size_t len=p[off],step=len?(len+3)&~(size_t)3:4;
  if(step>n-off)return VN_ROUTE_UNCERTAIN;
  if(i==2){for(unsigned j=0;j<4;j++)if(4+j<len)addr[i]|=(uint32_t)p[off+4+j]<<(24-8*j);seen|=1u<<i;}
  else if(len>=8&&p[off+1]==2){addr[i]=be(p+off+4);seen|=1u<<i;}
  off+=step;
 }
 if(off!=n||(seen&7)!=7||!index)return VN_ROUTE_UNCERTAIN;
 if(addr[0]!=e->dst||addr[1]!=e->local||addr[2]!=0xffffffffu||index!=e->ifindex||(flags&0x801)!=0x801||(flags&2))return VN_ROUTE_OTHER;
 return VN_ROUTE_TUPLE;
}
