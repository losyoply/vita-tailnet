#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "payload-check.h"
int main(void){PayloadSpan a={0x1000,0x2000,0x3000,64},b={0x4000,0x5000,0x6000,1434};assert(isolated(&a,&b));for(unsigned i=0;i<3;i++){PayloadSpan c=b;if(i==0)c.packet=a.data;if(i==1)c.segment=a.segment;if(i==2)c.data=a.packet;assert(!isolated(&a,&c));}PayloadSpan c=b;c.data=0x6021;assert(!isolated(&a,&c));c=b;c.size=1435;assert(!isolated(&a,&c));uint8_t x[66],y[1436];memset(x,0xcc,sizeof x);memset(y,0xcc,sizeof y);fill_pattern(x+1,64,1);fill_pattern(y+1,1434,2);assert(match_pattern(x+1,64,1)&&match_pattern(y+1,1434,2));assert(!match_pattern(x+1,64,2));y[1434]^=1;assert(!match_pattern(y+1,1434,2));clear_pattern(x+1,64);clear_pattern(y+1,1434);assert(x[0]==0xcc&&x[65]==0xcc&&y[0]==0xcc&&y[1435]==0xcc);for(unsigned i=1;i<65;i++)assert(x[i]==0);for(unsigned i=1;i<1435;i++)assert(y[i]==0);puts("payload pair: six-span isolation, bounded patterns, corruption and canaries passed");}
