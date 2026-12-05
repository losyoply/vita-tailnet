#ifndef VT_FINAL_IDENTITY_H
#define VT_FINAL_IDENTITY_H
#include "index-list.h"
/* 26 observed our MAC at 0x50 and 0x88 after traffic. No assertion
   about the meaning of 0x88; reject every other occurrence. */
static inline unsigned mac_mask(const uint8_t *p,const uint8_t mac[6]){
 unsigned m=0;for(unsigned i=0;i+6<=STRIDE;i++)if(!memcmp(p+i,mac,6))m|=i==0x50?1u:i==0x88?2u:4u;return m;
}
static inline unsigned final_index(const Buffer *base,int n,const Buffer *a,int an,const Buffer *b,int bn,const uint8_t mac[6]){
 int i=added_other0(base,n,a,an),j=added_other0(base,n,b,bn);
 if(i<0||j<0||!stable_names(a,an,b,bn)||!preserved_indices(base,n,a,an)||!preserved_indices(base,n,b,bn)||!preserved_indices(a,an,b,bn))return 0;
 const uint8_t *p=row(a,i),*q=row(b,j);unsigned x=mac_mask(p,mac),y=mac_mask(q,mac);
 if((x!=1&&x!=3)||x!=y||word(p+0x58)!=1280||word(q+0x58)!=1280||word(p+0x5c)!=1280||word(q+0x5c)!=1280)return 0;
 return list_index(p);
}
#endif
