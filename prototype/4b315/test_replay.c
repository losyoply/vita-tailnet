#include "kernel-replay.h"
#include <assert.h>
#include <stdio.h>
static unsigned pos;
static int rd(void *ctx,uint32_t ip,int masked,const char *name,Detail *out){(void)ctx;assert(pos<32);const Replay *r=&packets[pos++];assert(r->ip==ip&&r->masked==masked);return detail_parse(r->b,r->n,le32(r->b+20),name,out)==1;}
static int lp(void *ctx,Detail *out){return rd(ctx,0x7f000001u,0,"lo0",out);}
int main(void){KScope s={0};assert(!ks_capture(&s,1,rd,lp,NULL));assert(!ks_preflight(&s,rd,lp,NULL));assert(!ks_restored(&s,rd,lp,NULL)&&pos==32);for(unsigned i=0;i<32;i++){const Replay *r=&packets[i];Detail d={0};const char *name=r->ip==0x7f000001u?"lo0":"wlan0";uint32_t seq=le32(r->b+20);assert(detail_parse(r->b,r->n,seq,name,&d)==1);assert(detail_parse(r->b,r->n,seq+1,name,&d)!=1);assert(detail_parse(r->b,r->n-1,seq,name,&d)!=1);}
 puts("PASS all 32 exact hardware route replies through capture/preflight/restore; wrong sequence and truncation rejected");return 0;}
