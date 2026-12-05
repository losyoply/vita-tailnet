#include <assert.h>
#include <stdio.h>
#include "alloc-contract.h"
static unsigned calls,freed,fail,live,expected;static int owner,handle;
static void *allocate(void *d,uint32_t len,uint32_t align){assert(d==&owner&&len==expected&&align==4&&!live);calls++;if(fail)return NULL;live=1;return &handle;}
static void release(void *d,void *p){assert(d==&owner&&p==&handle&&live&&!fail);freed++;live=0;}
int main(void){assert(alloc_roundtrip(&owner,allocate,release,0,0)==-1);assert(alloc_roundtrip(NULL,allocate,release,1,0)==-1);assert(alloc_roundtrip(&owner,NULL,release,1,0)==-1);assert(alloc_roundtrip(&owner,allocate,NULL,1,0)==-1);assert(alloc_roundtrip(&owner,allocate,release,1,ALLOC_SIZES)==-1);assert(!calls&&!freed);const unsigned sizes[]={64,128,256,512,1024,1434};for(unsigned i=0;i<ALLOC_SIZES;i++){expected=sizes[i];for(unsigned j=0;j<ALLOC_ROUNDS;j++)assert(alloc_roundtrip(&owner,allocate,release,1,i)==1&&!live);}assert(calls==ALLOC_TOTAL&&freed==ALLOC_TOTAL);fail=1;for(unsigned i=0;i<ALLOC_SIZES;i++){expected=sizes[i];assert(alloc_roundtrip(&owner,allocate,release,1,i)==0&&!live);}assert(calls==ALLOC_TOTAL+ALLOC_SIZES&&freed==ALLOC_TOTAL);puts("opaque packet lifecycle: 48 paired calls, six NULL allocations, five rejected gates passed");}
