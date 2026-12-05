#include "data-plane.h"
#include "runner.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
static ReleasePlane d;
static const uint8_t mac[]={2,0x56,0x54,0x70,1,1},peer_mac[]={2,0x56,0x54,0x30,2,1};
static const uint32_t own=0x64400101;
typedef struct {RSNetwork n;PCPeer p[ME_N];unsigned pulled,injected,suspend,closed;} Fixture;
static void w16(uint8_t *p,unsigned x){p[0]=x>>8;p[1]=x;}
static void w32(uint8_t *p,uint32_t x){w16(p,x>>16);w16(p+2,x);}
static void pkt(uint8_t *p,uint32_t a,uint32_t b,unsigned sp,unsigned dp,int tcp,unsigned flags){size_t n=tcp?40:32;memset(p,0,n);p[0]=0x45;p[8]=64;p[9]=tcp?6:17;w16(p+2,n);w32(p+12,a);w32(p+16,b);w16(p+20,sp);w16(p+22,dp);if(tcp){p[32]=0x50;p[33]=flags;w16(p+34,4096);unsigned s=tf_sum(p+20,20,tf_sum(p+12,8,26));while(s>>16)s=(s&65535)+(s>>16);w16(p+36,(~s)&65535);}else w16(p+24,12);unsigned s=tf_sum(p,20,0);while(s>>16)s=(s&65535)+(s>>16);w16(p+10,(~s)&65535);}
static RSNetwork sample(void *v){return ((Fixture*)v)->n;}
static int pull(void *v,RSTicket t,uint8_t *p,size_t cap,size_t *n){Fixture *f=v;assert(pc_live(&d.channel,t,f->n)&&cap>=64);*n=0;if(f->pulled>=10)return EAGAIN;unsigned k=f->pulled++,i=k%5;memset(p,0,64);memcpy(p,peer_mac,6);memcpy(p+6,mac,6);w16(p+12,0x800);pkt(p+14,own,f->p[i].ip,5000+k,443,k>=5,2);*n=64;return 0;}
static int inject(void *v,RSTicket t,const uint8_t *p,size_t n){Fixture *f=v;GPacket g;assert(pc_live(&d.channel,t,f->n)&&n==64&&gp_parse(p+14,tf_u16(p+16),&g)&&g.dst==own);f->injected++;return 0;}
static int begin(void *v,RSTicket t){Fixture *f=v;DPBackend b={f,sample,pull,inject};f->pulled=f->injected=0;return dp_open(&d,t,own,mac,f->p,5,&b,0);}
static RPOpen opened(void *v,RSTicket t){Fixture *f=v;assert(pc_live(&d.channel,t,f->n));return (RPOpen){RP_DONE,own,1,1,1};}
static int step(void *v,RSTicket t){Fixture *f=v;int rc=dp_step(&d,1+f->pulled);if(rc)return rc;for(unsigned i=0;i<5;i++){uint8_t p[TF_MTU],r[40];size_t n=0;rc=pc_send(&d.channel,t,f->n,i,f->p[i].key,p,sizeof p,&n,1+f->pulled);if(rc==EAGAIN)continue;assert(!rc);GPacket g;assert(gp_parse(p,n,&g));assert(!pc_sent(&d.channel,t,f->n,i,f->p[i].key,PC_SENT,1+f->pulled));pkt(r,g.dst,g.src,g.dp,g.sp,g.protocol==6,0x12);assert(!pc_receive(&d.channel,t,f->n,i,f->p[i].key,r,g.protocol==6?40:32,1+f->pulled));}if(f->suspend){f->n=(RSNetwork){9,1,2,0};f->suspend=0;}return 0;}
static void revoke(void *v,RSTicket t){(void)v;if(d.active)assert(!dp_revoke(&d,t));}
static RPClose close_poll(void *v,RSTicket t,RSNetwork n){Fixture *f=v;(void)t;assert(!d.active&&!d.channel.active&&!d.edge.active);if(!n.ready)return (RPClose){RP_PENDING,0,0,0};f->closed++;return (RPClose){RP_DONE,1,1,1};}
int main(void){for(unsigned k=0;k<1000;k++){memset(&d,0,sizeof d);Fixture f={.n={0,0,1,1}};for(unsigned i=0;i<5;i++){f.p[i].ip=own+i+1;f.p[i].key[0]=i+1;}RPBackend b={&f,sample,begin,opened,step,revoke,close_poll};ReleaseRunner r;assert(rp_init(&r,&b));assert(rp_request(&r,1,1));assert(rp_tick(&r,0).state==RS_UI_ON);for(unsigned i=1;i<=12;i++)assert(rp_tick(&r,i).state==RS_UI_ON);assert(f.pulled==10&&f.injected==10);f.suspend=1;assert(rp_tick(&r,13).state==RS_UI_RECONNECTING&&!d.active);assert(rp_tick(&r,14).state==RS_UI_RECONNECTING&&!f.closed);f.n=(RSNetwork){14,6,3,1};assert(rp_tick(&r,1000).state==RS_UI_RECONNECTING&&f.closed==1);assert(rp_tick(&r,2000).state==RS_UI_ON);for(unsigned i=1;i<=12;i++)assert(rp_tick(&r,2000+i).state==RS_UI_ON);assert(f.pulled==10&&f.injected==10);assert(rp_request(&r,2,0));assert(rp_tick(&r,2013).state==RS_UI_OFF&&f.closed==2);}
 puts("RELEASE_PLANE_PASS 1000 integrated cycles: 20000 checked TCP/UDP Ethernet roundtrips, five lanes, active suspend and manual stop (mock OS/crypto)");}
