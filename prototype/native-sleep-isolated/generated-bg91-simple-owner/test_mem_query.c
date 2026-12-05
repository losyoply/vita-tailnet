#include <assert.h>
#include <stdio.h>
#include "mem-query.h"
static int d,p,live,freed,mode,observed;
static void *alloc(void *a,uint32_t n,uint32_t align){assert(a==&d&&!live&&align==4&&(n==64||n==1434));if(mode==1)return NULL;live=1;return &p;}
static void release(void *a,void *b){assert(a==&d&&b==&p&&live);live=0;freed++;}
static int query(void *ctx,void *b){assert(ctx==&d&&b==&p&&live);observed++;return mode==2?0:1;}
int main(void){assert(span_ok(0x1000,36));assert(!span_ok(0,36)&&!span_ok(0x1001,36)&&!span_ok(UINTPTR_MAX-3,36)&&!span_ok(0x1000,0));assert(within_block(0x1000,36,0x1000,4096));assert(within_block(0x1fdc,36,0x1000,4096));assert(!within_block(0x1fe0,36,0x1000,4096));assert(!within_block(0xffc,36,0x1000,4096));assert(!within_block(UINTPTR_MAX-7,4,UINTPTR_MAX-15,32));assert(query_roundtrip(&d,alloc,release,0,query,&d,0)==-1&&!live&&!freed);assert(query_roundtrip(&d,alloc,release,0,query,&d,1)==1&&!live&&freed==1&&observed==1);mode=1;assert(query_roundtrip(&d,alloc,release,5,query,&d,1)==0&&!live&&freed==1&&observed==1);mode=2;assert(query_roundtrip(&d,alloc,release,5,query,&d,1)==-2&&!live&&freed==2&&observed==2);puts("mapping bounds and opaque lifecycle: reject overflow, NULL, denied query; exactly-once free passed");}
