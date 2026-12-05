#include <assert.h>
#include <stdio.h>
#include "final-identity.h"
static const uint8_t mac[6]={2,0x56,0x54,0x27,1,1};
static void entry(Buffer *b,unsigned i,const char *name,unsigned idx){uint8_t *p=b->data+i*STRIDE;memcpy(p,name,strlen(name));p[0x20]=idx;}
int main(void){Buffer base,a,b;prepare(&base);entry(&base,0,"lo0",1);entry(&base,1,"unknown",2);entry(&base,2,"wlan0",3);a=base;entry(&a,3,"other0",4);uint8_t *p=a.data+3*STRIDE;memcpy(p+0x50,mac,6);put32(p+0x58,1500);put32(p+0x5c,1500);b=a;assert(final_index(&base,3,&a,4,&b,4,mac)==4);memcpy(p+0x88,mac,6);assert(!final_index(&base,3,&a,4,&b,4,mac));b=a;assert(final_index(&base,3,&a,4,&b,4,mac)==4);assert(!own_index(&base,3,&a,4,&b,4,mac));
 memcpy(p+0xa0,mac,6);b=a;assert(!final_index(&base,3,&a,4,&b,4,mac));memset(p+0xa0,0,6);memset(p+0x50,0,6);b=a;assert(!final_index(&base,3,&a,4,&b,4,mac));memcpy(p+0x50,mac,6);p[0x20]=3;b=a;assert(!final_index(&base,3,&a,4,&b,4,mac));p[0x20]=4;put32(p+0x58,1420);b=a;assert(!final_index(&base,3,&a,4,&b,4,mac));puts("final identity: known duplicate offset accepted; unexpected copies, stale/missing identity and changed MTU rejected");}
