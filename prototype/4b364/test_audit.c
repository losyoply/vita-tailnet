#include "os_audit.h"
#include <assert.h>
#include <stdio.h>
typedef struct {unsigned fault,calls,flags;} F;
static void putrow(Buffer *b,unsigned i,const char *name,unsigned idx){uint8_t *r=b->data+i*STRIDE;memcpy(r,name,strlen(name));r[0x20]=idx;}
static int list(void *v,Buffer *b){F *f=v;f->calls++;putrow(b,0,"lo0",1);putrow(b,1,"wlan0",2);if(f->fault==1)return 2;putrow(b,2,"other0",3);uint8_t *r=b->data+2*STRIDE;const uint8_t mac[6]={2,0x56,0x54,0x30,1,1};memcpy(r+0x50,mac,6);r[0x58]=r[0x5c]=0xdc;r[0x59]=r[0x5d]=5;if(f->fault==2&&f->calls==2)r[0x20]=4;if(f->fault==3)r[0x50]^=1;if(f->fault==4)r[0x58]=0;if(f->fault==5)b->after[0]^=1;if(f->fault==6){putrow(b,3,"other1",4);return 4;}return 3;}
static int flags(void *v,const char *name,uint32_t *out){F *f=v;if(strcmp(name,"other0"))return -6;if(f->fault==1)return -6;*out=f->flags;return f->fault==7?-1:0;}
static int addr(void *v,const char *name){F *f=v;assert(!strcmp(name,"other0"));return f->fault==8?0:-49;}
int main(void){Buffer a,b;OAudit o;F f={0};OAOps op={&f,list,flags,addr};const unsigned want[]={OA_IDLE,OA_ABSENT,OA_LIST,OA_IDENTITY,OA_IDENTITY,OA_LIST,OA_OTHER,OA_FLAGS,OA_ADDRESS};for(unsigned i=0;i<9;i++){f=(F){i,0,0x8802};oa_query(&op,&a,&b,&o);assert(o.status==want[i]);}for(unsigned i=0;i<65536;i++){f=(F){0,0,i};oa_query(&op,&a,&b,&o);assert((o.status==OA_IDLE)==(i==0x8802||i==0x8c02));}puts("OS_AUDIT_PASS absent/foreign/changed/active/address and 65536 flags");}
