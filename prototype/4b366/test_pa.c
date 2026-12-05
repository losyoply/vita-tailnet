#include "pa_contract.h"
#include <assert.h>
#include <stdio.h>
typedef struct {int mode,broken;unsigned calls;} Fixture;
static int query(void *v,uintptr_t a,uintptr_t *p){
 Fixture *f=v;f->calls++;
 if(f->broken==1)return f->mode;
 *p=0x4000+(a&4095u);
 if(f->broken==2)*p=0x4000;
 if(f->broken==3&&f->calls%2==0)*p+=4;
 if(f->broken==4&&f->calls%2==0)return 1-f->mode;
 if(f->broken==5&&a%4096==4092)*p=0;
 return f->mode;
}
int main(void){
 PAProof a,b;uintptr_t p=0;
 for(int m=0;m<=1;m++){Fixture f={m,0,0};assert(pa_calibrate(query,&f,0x1000,&a)&&a.mode==m&&a.base==0x4000);assert(pa_calibrate(query,&f,0x1000,&b)&&pa_same(&a,&b));assert(pa_sample(query,&f,0x1004,m,&p)==m&&p==0x4004);assert(pa_sample(query,&f,0x1004,1-m,&p)<0);for(int k=1;k<=5;k++){f=(Fixture){m,k,0};assert(!pa_calibrate(query,&f,0x1000,&b));}}
 Fixture f={2,0,0};assert(!pa_calibrate(query,&f,0x1000,&a));f.mode=-1;assert(!pa_calibrate(query,&f,0x1000,&a));f.mode=1;assert(!pa_calibrate(query,&f,0x1004,&a));b=a;b.base+=4096;assert(!pa_same(&a,&b));puts("PA_CONTRACT_PASS modes 0/1, unwritten output, inconsistent status/address, offsets and bounds");
}
