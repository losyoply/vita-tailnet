#include "reentry.h"
#include <assert.h>
#include <stdio.h>
static const uint8_t mac[6]={2,0x56,0x54,0x30,1,1};
static void iface(Buffer *b,int i,const char *name,int index,int owned){
 uint8_t *r=b->data+i*STRIDE;memcpy(r,name,strlen(name)+1);r[0x20]=index;
 if(owned){memcpy(r+0x50,mac,6);r[0x58]=r[0x5c]=0xdc;r[0x59]=r[0x5d]=5;}
}
int main(void){
 Buffer a,b,out;prepare(&a);iface(&a,0,"lo0",1,0);iface(&a,1,"wlan0",2,0);iface(&a,2,"other0",4,1);b=a;int n=0;
 assert(reentry_baseline(&out,&n,&a,3,&b,3,mac,2)==4&&n==2&&locate(&out,n,"other0")<0);
 for(unsigned f=0;f<5;f++){b=a;if(f==0)b.data[2*STRIDE+0x50]^=1;else if(f==1)b.data[2*STRIDE+0x20]=5;else if(f==2)b.data[2*STRIDE+0x58]=0;else if(f==3)b.before[0]=0;else b.data[STRIDE+0x20]=3;assert(!reentry_baseline(&out,&n,&a,3,&b,3,mac,2));}
 for(unsigned mask=0;mask<32;mask++){int t=!!(mask&1),same=!!(mask&2),r=!!(mask&4),p=!!(mask&8),g=!!(mask&16);assert(reentry_allowed(t,same,r,p,g)==(t&&(same||(r&&p&&g))));}
 puts("REENTRY_PASS clean cross-process admission, owned interface reconstruction, 5 identity faults, 32 admission cases");
}
