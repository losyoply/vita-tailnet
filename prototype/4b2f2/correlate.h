#ifndef VT_CORRELATE_H
#define VT_CORRELATE_H
#include "scan.h"
static inline const uint8_t *row(const Buffer *b,unsigned i){return b->data+i*STRIDE;}
static inline int valid(const Buffer *b,int n){if(n<1||n>(int)COUNT||!intact(b))return 0;for(int i=0;i<n;i++){const uint8_t *p=row(b,i);if(!p[0]||!memchr(p,0,16))return 0;for(int j=0;j<i;j++)if(!strncmp((const char*)p,(const char*)row(b,j),16))return 0;}return 1;}
static inline int locate(const Buffer *b,int n,const char *name){if(!valid(b,n))return -1;for(int i=0;i<n;i++)if(!strncmp((const char*)row(b,i),name,16))return i;return -1;}
static inline int stable_names(const Buffer *a,int an,const Buffer *b,int bn){if(an!=bn||!valid(a,an)||!valid(b,bn))return 0;for(int i=0;i<an;i++)if(locate(b,bn,(const char*)row(a,i))<0)return 0;return 1;}
static inline int added_other0(const Buffer *a,int an,const Buffer *b,int bn){if(!valid(a,an)||!valid(b,bn)||bn!=an+1||locate(a,an,"other0")>=0)return -1;for(int i=0;i<an;i++)if(locate(b,bn,(const char*)row(a,i))<0)return -1;return locate(b,bn,"other0");}
static inline int unique_mac(const uint8_t *p,const uint8_t mac[6]){int found=-1;for(unsigned i=0;i+6<=STRIDE;i++)if(!memcmp(p+i,mac,6)){if(found>=0)return -1;found=(int)i;}return found;}
#endif
