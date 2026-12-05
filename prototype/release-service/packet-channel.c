#include "packet-channel.h"
#include <errno.h>
#include <string.h>
static void wipe(void *v,size_t n){volatile uint8_t *p=v;while(n--)*p++=0;}
static int equal(RSTicket a,RSTicket b){return a.serial&&a.serial==b.serial&&a.network.native==b.network.native&&a.network.shell==b.network.shell&&a.network.link==b.network.link;}
static int tail(uint32_t a){return (a&0xffc00000u)==0x64400000u;}
static int key_ok(const uint8_t *p){unsigned k=0;for(unsigned i=0;i<32;i++)k|=p[i];return k!=0;}
int pc_live(const PacketChannel *c,RSTicket t,RSNetwork n){return c&&c->active&&equal(c->ticket,t)&&n.ready==1&&t.network.ready==1&&t.network.native==n.native&&t.network.shell==n.shell&&t.network.link==n.link;}
int pc_open(PacketChannel *c,RSTicket t,uint32_t own,const PCPeer *p,unsigned count){
 if(!c||c->active||!t.serial||t.serial<=c->last_serial||t.network.ready!=1||!t.network.link||!tail(own)||!p||!count||count>ME_N)return EINVAL;
 for(unsigned i=0;i<count;i++){if(!tail(p[i].ip)||p[i].ip==own||!key_ok(p[i].key)||p[i].count>PC_RULES)return EINVAL;for(unsigned j=0;j<i;j++)if(p[j].ip==p[i].ip||!memcmp(p[j].key,p[i].key,32))return EINVAL;for(unsigned j=0;j<p[i].count;j++){const PCRule *r=&p[i].rule[j];if((r->proto!=6&&r->proto!=17)||!r->first||r->last<r->first)return EINVAL;}}
 wipe(c,sizeof *c);c->ticket=t;c->last_serial=t.serial;c->own=own;c->count=count;for(unsigned i=0;i<count;i++)c->lane[i].peer=p[i];c->active=1;return 0;
}
static int push(PCRing *r,const uint8_t *p,size_t n){if(r->count==PC_DEPTH)return EAGAIN;PCPacket *s=&r->slots[(r->head+r->count)%PC_DEPTH];memcpy(s->data,p,n);s->len=(uint16_t)n;r->count++;return 0;}
static int pop(PCRing *r,uint8_t *p,size_t cap,size_t *n){if(!r->count)return EAGAIN;PCPacket *s=&r->slots[r->head];if(!s->len||s->len>cap)return ENOSPC;memcpy(p,s->data,s->len);*n=s->len;wipe(s,sizeof *s);r->head=(r->head+1)%PC_DEPTH;r->count--;return 0;}
int pc_offer(PacketChannel *c,RSTicket t,RSNetwork n,const uint8_t *p,size_t z){GPacket g;if(!pc_live(c,t,n))return ESTALE;if(!gp_parse(p,z,&g)||g.src!=c->own)return EACCES;for(unsigned i=0;i<c->count;i++)if(g.dst==c->lane[i].peer.ip)return push(&c->lane[i].tx,p,z);return EACCES;}
static int lane_ok(PacketChannel *c,unsigned i,const uint8_t *key){return i<c->count&&key&&!memcmp(key,c->lane[i].peer.key,32);}
/* A take reserves only the queue head. The trusted transport must report
 * successful authenticated submission before any reply permission exists. */
static int outbound_allowed(PCLane *l,GPacket g,const uint8_t *p,uint64_t now){if(g.protocol==6)return of_can_send(l->tcp,g.sp,g.dp,p[33],now);if(ur_allow(l->replies,g.sp,g.dp,now)||ur_allow(l->udp,g.sp,g.dp,now))return 1;for(unsigned i=0;i<UR_COUNT;i++)if(!ur_live(l->udp+i,now))return 1;return 0;}
static void discard(PCRing *r){wipe(&r->slots[r->head],sizeof r->slots[0]);r->head=(r->head+1)%PC_DEPTH;r->count--;}
int pc_send(PacketChannel *c,RSTicket t,RSNetwork n,unsigned i,const uint8_t key[32],uint8_t *p,size_t cap,size_t *z,uint64_t now){
 if(!z)return EINVAL;*z=0;if(!pc_live(c,t,n))return ESTALE;if(!p||!lane_ok(c,i,key))return EACCES;PCLane *l=&c->lane[i];if(l->sending)return EBUSY;if(!l->tx.count)return EAGAIN;PCPacket *h=&l->tx.slots[l->tx.head];if(h->len>cap)return ENOSPC;GPacket g;if(!gp_parse(h->data,h->len,&g)||g.src!=c->own||g.dst!=l->peer.ip||!outbound_allowed(l,g,h->data,now)){discard(&l->tx);return EACCES;}memcpy(p,h->data,h->len);*z=h->len;l->sending=1;return 0;
}
int pc_sent(PacketChannel *c,RSTicket t,RSNetwork n,unsigned i,const uint8_t key[32],unsigned result,uint64_t now){
 if(!pc_live(c,t,n))return ESTALE;if(!lane_ok(c,i,key)||result>PC_DROP)return EACCES;PCLane *l=&c->lane[i];if(!l->sending||!l->tx.count)return EINVAL;l->sending=0;if(result==PC_RETRY)return 0;PCPacket *h=&l->tx.slots[l->tx.head];GPacket g;int rc=0;
 if(result==PC_SENT){if(!gp_parse(h->data,h->len,&g)||g.src!=c->own||g.dst!=l->peer.ip||!outbound_allowed(l,g,h->data,now))rc=EACCES;else if(g.protocol==6)of_sent(l->tcp,g.sp,g.dp,h->data[33],now);else if(!ur_allow(l->replies,g.sp,g.dp,now)&&!ur_add(l->udp,g.sp,g.dp,now))rc=EACCES;}
 discard(&l->tx);return rc;
}
static int allowed(const PCPeer *p,GPacket g){for(unsigned i=0;i<p->count;i++)if(p->rule[i].proto==g.protocol&&g.dp>=p->rule[i].first&&g.dp<=p->rule[i].last)return 1;return 0;}
int pc_receive(PacketChannel *c,RSTicket t,RSNetwork n,unsigned i,const uint8_t key[32],const uint8_t *p,size_t z,uint64_t now){
 if(!pc_live(c,t,n))return ESTALE;if(!lane_ok(c,i,key))return EACCES;PCLane *l=&c->lane[i];GPacket g;if(!gp_parse(p,z,&g)||g.src!=l->peer.ip||g.dst!=c->own)return EACCES;
 struct of_tcp *reply=NULL;int udp_reply=0;if(g.protocol==6)reply=of_reply(l->tcp,g.dp,g.sp,p[33],now);else udp_reply=ur_allow(l->udp,g.dp,g.sp,now);
 if(!reply&&!udp_reply&&!allowed(&l->peer,g))return EACCES;if(l->rx.count==PC_DEPTH)return EAGAIN;
 if(!reply&&!udp_reply){if(g.protocol==6){if(!tr_in(l->reverse,g.dp,g.sp,p[33],now))return EAGAIN;}else if(!ur_add(l->replies,g.dp,g.sp,now))return EAGAIN;}
 int rc=push(&l->rx,p,z);if(!rc&&reply)of_received(reply,p[33],now);return rc;
}
int pc_take(PacketChannel *c,RSTicket t,RSNetwork n,unsigned i,uint8_t *p,size_t cap,size_t *z){if(!z)return EINVAL;*z=0;if(!pc_live(c,t,n))return ESTALE;if(!p||i>=c->count)return EINVAL;return pop(&c->lane[i].rx,p,cap,z);}
int pc_revoke(PacketChannel *c,RSTicket t){if(!c||!equal(c->ticket,t))return ESTALE;uint64_t serial=c->last_serial;wipe(c,sizeof *c);c->last_serial=serial;return 0;}
