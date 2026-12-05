#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "attach-contract.h"
int main(void){unsigned count=0;uint32_t fw[]={0,0x03600000,0x03650000,0x03700000,0x03740000},nid[]={0,0xCB8F71F4,0x12345678};for(unsigned i=0;i<5;i++)for(unsigned j=0;j<3;j++)for(int m=0;m<2;m++)for(int r=0;r<2;r++){assert(eligible(fw[i],nid[j],m,r)==((i==2||i==3)&&j==1&&m&&r));count++;}char b[64]={0};unsigned n=field(b,"result",0x80010016);assert(n==strlen("result=0x80010016\n")&&!memcmp(b,"result=0x80010016\n",n));for(unsigned a=0;a<256;a++)for(unsigned z=0;z<256;z++){int expected=-1;for(int i=0;i<8;i++)if(!(a&(1u<<i))&&z==(a|(1u<<i)))expected=i;assert(unique_new(a,z)==expected);}printf("attach identity gate: %u combinations; 65536 snapshot pairs; log format passed\n",count);return 0;}
