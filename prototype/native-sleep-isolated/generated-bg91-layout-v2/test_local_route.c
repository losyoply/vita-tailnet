#include <assert.h>
#include <stdio.h>
#include "local-route.h"
static unsigned reply(uint8_t *p,int connected){unsigned n=RH+16+16;memset(p,0,n);p[0]=n;p[2]=3;p[3]=4;put32(p+8,connected?1:3);put32(p+12,5);p[RH]=16;p[RH+1]=2;w32(p+RH+4,connected?TEST_NET:0);p[RH+16]=16;p[RH+17]=2;w32(p+RH+20,connected?TEST_MASK:0);return n;}
int main(void){uint8_t b[RCAP];for(int c=0;c<=1;c++){unsigned n=reply(b,c);assert(route_scope(b,n,c));assert(!route_scope(b,n,!c));for(unsigned i=0;i<n;i++)assert(!route_scope(b,i,c));b[RH+7]^=1;assert(!route_scope(b,n,c));n=reply(b,c);b[RH+23]^=1;assert(!route_scope(b,n,c));n=reply(b,c);b[24]=1;assert(!route_scope(b,n,c));n=reply(b,c);b[12]=1;assert(!route_scope(b,n,c));}puts("local route guard: exact default and connected scope, truncation and mismatch passed");}
