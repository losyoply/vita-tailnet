#include "edge-burst.h"
#include <errno.h>
static void wipe(void *p,size_t n){volatile uint8_t *v=p;while(n--)*v++=0;}
static int mac(const uint8_t *p){unsigned a=0;for(unsigned i=0;i<6;i++)a|=p[i];return a&&!(p[0]&1);}
static void w16(uint8_t *p,unsigned x){p[0]=x>>8;p[1]=x;}
static void w32(uint8_t *p,uint32_t x){w16(p,x>>16);w16(p+2,x);}
static int wait_rc(int r){return r==EAGAIN||r==ENOSPC||r==EBUSY;}
static int lane(ME *m,uint32_t ip){for(unsigned i=0;i<m->count;i++)if(m->peer[i].ip==ip)return (int)i;return -1;}
void me_stop(ME *m){if(m){m->active=0;wipe(m->frame,sizeof m->frame);wipe(m->ip,sizeof m->ip);for(unsigned i=0;i<ME_N;i++){wipe(m->peer[i].queue,sizeof m->peer[i].queue);m->peer[i].count=m->peer[i].head=0;}}}
static int fail(ME *m,unsigned why){m->fault=why;me_stop(m);return EIO;}
static int guard(ME *m){return m->active&&m->io.guard(m->io.ctx,m->owner);}
int me_start_count(ME *m,const MEIO *io,uint64_t owner,uint32_t local,const uint8_t lm[6],const uint32_t ip[ME_N],const uint8_t pm[ME_N][6],unsigned count,uint64_t now){
 if(!m||m->active||m->fault||!io||!io->guard||!io->pull||!io->inject||!io->offer||!io->take||!owner||!local||!lm||!ip||!pm||!count||count>ME_N||!mac(lm))return EINVAL;
 for(unsigned i=0;i<count;i++){
  if(!ip[i]||ip[i]==local||!mac(pm[i])||!memcmp(lm,pm[i],6))return EINVAL;
  /* One virtual gateway MAC may legitimately serve several exact /32s.
   * The IP chooses the lane; the WireGuard layer separately verifies
   * peer identity. The gateway MAC is not an authentication credential. */
  for(unsigned j=0;j<i;j++)if(ip[i]==ip[j])return EINVAL;
 }
 if(!io->guard(io->ctx,owner))return EINVAL;
 memset(m,0,sizeof *m);m->io=*io;m->owner=owner;m->local=local;m->last=now;m->count=count;memcpy(m->mac,lm,6);
 for(unsigned i=0;i<count;i++){m->peer[i].ip=ip[i];memcpy(m->peer[i].mac,pm[i],6);}
 m->active=1;return 0;
}
int me_start(ME *m,const MEIO *io,uint64_t owner,uint32_t local,const uint8_t lm[6],const uint32_t ip[ME_N],const uint8_t pm[ME_N][6],uint64_t now){return me_start_count(m,io,owner,local,lm,ip,pm,ME_N,now);}
static int inject(ME *m,size_t n){if(!guard(m))return fail(m,1);if(!tf_capacity(n)||m->io.inject(m->io.ctx,m->frame,n))return fail(m,2);return 0;}
static int arp(ME *m,size_t n){uint8_t *f=m->frame,*a=f+14;static const uint8_t bc[6]={255,255,255,255,255,255};if(n<42||n>64||memcmp(f+6,m->mac,6)||tf_u16(a)!=1||tf_u16(a+2)!=0x800||a[4]!=6||a[5]!=4||tf_u16(a+6)!=1||memcmp(a+8,m->mac,6)||tf_u32(a+14)!=m->local)return EINVAL;int i=lane(m,tf_u32(a+24));if(i<0||(memcmp(f,bc,6)&&memcmp(f,m->peer[i].mac,6)))return EINVAL;MEPeer *p=&m->peer[i];memset(f,0,64);memcpy(f,m->mac,6);memcpy(f+6,p->mac,6);w16(f+12,0x806);w16(a,1);w16(a+2,0x800);a[4]=6;a[5]=4;w16(a+6,2);memcpy(a+8,p->mac,6);w32(a+14,p->ip);memcpy(a+18,m->mac,6);w32(a+24,m->local);int rc=inject(m,64);if(!rc)p->arp++;return rc;}
static int reject(ME *m,unsigned why,size_t n,unsigned type){
 if(!m->reject_reason){m->reject_reason=why;m->reject_length=n;m->reject_type=type;}
 return EINVAL;
}
/* Same native worker, no concurrent mutation. Preserve inbound handling. */
int me_cancel_pending(ME *m){
 if(!m||!guard(m)||m->fault||!m->count||m->count>ME_N)return ESTALE;
 for(unsigned i=0;i<m->count;i++)if(m->peer[i].count>ME_DEPTH||m->peer[i].head>=ME_DEPTH)return ESTALE;
 m->closing=1;
 for(unsigned i=0;i<m->count;i++){MEPeer *q=&m->peer[i];m->cancelled+=q->count;wipe(q->queue,sizeof q->queue);q->count=q->head=0;}
 return 0;
}
static int output(ME *m,size_t n,uint64_t now){
 uint8_t *f=m->frame;if(n<14||n>TF_MAX)return reject(m,1,n,0);
 unsigned type=tf_u16(f+12);
 if(type==0x806){int rc=arp(m,n);return rc==EINVAL?reject(m,2,n,type):rc;}
 if(n<42||type!=0x800||memcmp(f+6,m->mac,6))return reject(m,3,n,type);
 size_t z=tf_u16(f+16);GPacket a;
 if(z>n-14||(z!=n-14&&n>64))return reject(m,4,n,type);
 if(!gp_parse(f+14,z,&a)||a.src!=m->local)return reject(m,5,n,type);
 int i=lane(m,a.dst);if(i<0||memcmp(f,m->peer[i].mac,6))return reject(m,6,n,type);
 MEPeer *p=&m->peer[i];
 if(!guard(m))return fail(m,1);
 if(m->closing){m->cancelled++;return 0;}
 if(!p->count){
  int rc=m->io.offer(m->io.ctx,f+14,z);
  if(!rc){p->offered++;return 0;}
  if(rc==EACCES){m->policy_drops++;return 0;}
  if(!wait_rc(rc))return fail(m,3);
  p->waits++;
 }
 /* A congested peer may lose packets, as on an ordinary network.
  * Never block unrelated peers or terminate the whole session because
  * one destination has a full queue. TCP retransmission is handled by
  * the socket stack; UDP retains its usual best-effort semantics. */
 if(p->count>=ME_DEPTH){p->dropped++;return 0;}
 MESlot *q=&p->queue[(p->head+p->count)%ME_DEPTH];
 memcpy(q->bytes,f+14,z);q->len=z;q->since=now;
 if(++p->count>p->high)p->high=p->count;
 return 0;
}
int me_step(ME *m,uint64_t now){if(!m||!m->active)return ECANCELED;if(now<m->last||!guard(m)||!m->count||m->count>ME_N)return fail(m,1);m->last=now;for(unsigned j=0;j<m->count;j++){unsigned i=(m->turn+j)%m->count;MEPeer *p=&m->peer[i];if(p->count){
 MESlot *q=&p->queue[p->head];
 if(now-q->since>=ME_STALL){
  p->dropped++;wipe(q,sizeof *q);p->head=(p->head+1)%ME_DEPTH;p->count--;
 }else{
 if(!guard(m))return fail(m,1);
 int rc=m->io.offer(m->io.ctx,q->bytes,q->len);
 if(!rc){p->offered++;wipe(q,sizeof *q);p->head=(p->head+1)%ME_DEPTH;p->count--;}
 else if(wait_rc(rc))p->waits++;
 else if(rc==EACCES){m->policy_drops++;wipe(q,sizeof *q);p->head=(p->head+1)%ME_DEPTH;p->count--;}
 else return fail(m,3);
 }
}
 if(!guard(m))return fail(m,1);
 size_t n=0;int rc=m->io.take(m->io.ctx,i,m->ip,sizeof m->ip,&n);if(!rc){GPacket a;if(!gp_parse(m->ip,n,&a)||a.src!=p->ip||a.dst!=m->local)return fail(m,4);size_t z=n+14;if(z<64)z=64;memset(m->frame,0,z);memcpy(m->frame,m->mac,6);memcpy(m->frame+6,p->mac,6);w16(m->frame+12,0x800);memcpy(m->frame+14,m->ip,n);if(inject(m,z))return EIO;p->injected++;}else if(!wait_rc(rc)||n)return fail(m,4);wipe(m->ip,sizeof m->ip);}
 m->turn=(m->turn+1)%m->count;if(!guard(m))return fail(m,1);
 size_t n=0;int rc=m->io.pull(m->io.ctx,m->frame,sizeof m->frame,&n);if(!rc){rc=output(m,n,now);if(rc==EINVAL){m->rejected++;rc=0;}if(rc)return rc;}else if(!wait_rc(rc)||n)return fail(m,5);wipe(m->frame,sizeof m->frame);return 0;}
int me_idle(const ME *m){if(!m||!m->active)return 0;for(unsigned i=0;i<m->count;i++)if(m->peer[i].count)return 0;return 1;}
