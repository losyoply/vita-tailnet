#include "forward-session.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
static const uint8_t lm[6]={2,0x56,0x54,0x68,1,1};
static const uint8_t pm[ME_N][6]={{2,0x56,0x54,0x68,2,1},{2,0x56,0x54,0x68,2,1}};
static const uint32_t ips[ME_N]={0x64400102,0x64400103},own=0x64400101;
typedef struct {FFToken token;unsigned ready,retired,blocked,pulled,offered,injected,taken;} Mock;
static int same(Mock *m,FFToken t){return m->token.native==t.native&&m->token.shell==t.shell&&m->token.serial==t.serial;}
static int ready(void *v,FFToken t){Mock *m=v;return same(m,t)&&m->ready;}
static int retired(void *v,FFToken t){Mock *m=v;return same(m,t)&&m->retired;}
static void w16(uint8_t *p,unsigned x){p[0]=x>>8;p[1]=x;}
static void w32(uint8_t *p,uint32_t x){w16(p,x>>16);w16(p+2,x);}
static void packet(uint8_t *p,uint32_t a,uint32_t b){memset(p,0,32);p[0]=0x45;p[8]=64;p[9]=17;w16(p+2,32);w32(p+12,a);w32(p+16,b);w16(p+20,1234);w16(p+22,4321);w16(p+24,12);unsigned s=tf_sum(p,20,0);while(s>>16)s=(s&65535)+(s>>16);w16(p+10,(~s)&65535);}
static int pull(void *v,FFToken t,uint8_t *p,size_t c,size_t *n){Mock *m=v;assert(ready(v,t)&&c>=64);*n=0;if(m->pulled>=4)return EAGAIN;unsigned i=m->pulled++%2;memset(p,0,64);memcpy(p,pm[i],6);memcpy(p+6,lm,6);w16(p+12,0x800);packet(p+14,own,ips[i]);*n=64;return 0;}
static int offer(void *v,FFToken t,const uint8_t *p,size_t n){Mock *m=v;GPacket g;assert(ready(v,t)&&gp_parse(p,n,&g)&&g.src==own);if(m->blocked&&g.dst==ips[0])return EAGAIN;m->offered++;return 0;}
static int take(void *v,FFToken t,unsigned i,uint8_t *p,size_t c,size_t *n){Mock *m=v;assert(ready(v,t)&&c>=32&&i<2);*n=0;if(m->taken>=4)return EAGAIN;packet(p,ips[i],own);*n=32;m->taken++;return 0;}
static int inject(void *v,FFToken t,const uint8_t *p,size_t n){Mock *m=v;GPacket g;assert(ready(v,t)&&n==64&&gp_parse(p+14,32,&g)&&g.dst==own);m->injected++;return 0;}
static FreshForward f;
static void wiped(void){assert(!f.edge.active);for(unsigned i=0;i<ME_N;i++){assert(!f.edge.peer[i].count);for(unsigned j=0;j<ME_DEPTH;j++)assert(!f.edge.peer[i].queue[j].len);}}
int main(void){
 for(unsigned k=0;k<10000;k++){
  memset(&f,0,sizeof f);Mock m={.token={0,0,1},.ready=1,.blocked=1};FFBackend b={&m,ready,retired,pull,inject,offer,take};
  FFToken t=m.token;assert(!ff_start(&f,&b,t,own,lm,ips,pm,2,0));
  for(unsigned i=1;i<=4;i++)assert(!ff_step(&f,t,i));assert(m.offered==2&&m.injected==4&&f.edge.peer[0].count==2);
  m.ready=0;assert(ff_step(&f,t,5)==ESTALE);wiped();assert(ff_retire(&f,t)==EBUSY);assert(ff_start(&f,&b,t,own,lm,ips,pm,2,6)==EBUSY);m.retired=1;assert(!ff_retire(&f,t));
  FFToken t2={14,6,2};m=(Mock){.token=t2,.ready=1};assert(ff_start(&f,&b,t,own,lm,ips,pm,2,0)==ESTALE);assert(!ff_start(&f,&b,t2,own,lm,ips,pm,2,0));assert(ff_step(&f,t,1)==ESTALE);assert(ff_park(&f,t)==ESTALE);
  for(unsigned i=1;i<=4;i++)assert(!ff_step(&f,t2,i));assert(m.offered==4&&m.injected==4);assert(!ff_park(&f,t2));wiped();m.retired=1;assert(!ff_retire(&f,t2));
  FFToken t3={22,10,3};m=(Mock){.token=t3,.ready=1};assert(!ff_start(&f,&b,t3,own,lm,ips,pm,2,0));assert(ff_step(&f,t2,1)==ESTALE);assert(!ff_step(&f,t3,1));assert(!ff_park(&f,t3));wiped();m.retired=1;assert(!ff_retire(&f,t3));
 }
 puts("FRESH_FORWARD_PASS 10000 three-session cycles; actual Ethernet/IP edge; stale generation, backlog, retirement and peer scope gates");return 0;
}
