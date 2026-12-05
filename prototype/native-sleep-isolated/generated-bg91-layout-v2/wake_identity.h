#ifndef VT_WAKE_IDENTITY_H
#define VT_WAKE_IDENTITY_H
#include "final-identity.h"
/* Hardware 64, two read-only snapshots: after wake the owned MAC is
 * present at 0x50 and 0x98. Never treat an arbitrary secondary copy as
 * identity. Keep exact indices, names, MTU, primary MAC and stable pair. */
static inline unsigned wake_mac_mask(const uint8_t *p,const uint8_t mac[6]){
 unsigned m=0;for(unsigned i=0;i+6<=STRIDE;i++)if(!memcmp(p+i,mac,6))m|=i==0x50?1u:i==0x88?2u:i==0x98?8u:4u;return m;
}
static inline unsigned wake_final_index(const Buffer *base,int n,const Buffer *a,int an,const Buffer *b,int bn,const uint8_t mac[6]){
 int i=added_other0(base,n,a,an),j=added_other0(base,n,b,bn);
 if(i<0||j<0||!stable_names(a,an,b,bn)||!preserved_indices(base,n,a,an)||!preserved_indices(base,n,b,bn)||!preserved_indices(a,an,b,bn))return 0;
 const uint8_t *p=row(a,i),*q=row(b,j);unsigned x=wake_mac_mask(p,mac),y=wake_mac_mask(q,mac);
 if((x!=1&&x!=3&&x!=9)||x!=y||word(p+0x58)!=1280||word(q+0x58)!=1280||word(p+0x5c)!=1280||word(q+0x5c)!=1280)return 0;
 for(int k=0;k<an;k++)if(k!=i&&wake_mac_mask(row(a,k),mac))return 0;
 for(int k=0;k<bn;k++)if(k!=j&&wake_mac_mask(row(b,k),mac))return 0;
 return list_index(p);
}
#endif
