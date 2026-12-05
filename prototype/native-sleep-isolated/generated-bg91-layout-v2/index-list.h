#ifndef VT_INDEX_LIST_H
#define VT_INDEX_LIST_H
#include "correlate.h"
#include "route-read.h"
/* 0x20 is the sole aligned uint16 candidate corroborated in stage 14.
 * No assumption that the candidate is the list slot or that width is 32. */
static inline unsigned list_index(const uint8_t *p){return le16(p+0x20);}
static inline int unique_indices(const Buffer *b,int n){if(!valid(b,n))return 0;for(int i=0;i<n;i++){unsigned x=list_index(row(b,i));if(!x)return 0;for(int j=0;j<i;j++)if(list_index(row(b,j))==x)return 0;}return 1;}
static inline int preserved_indices(const Buffer *a,int an,const Buffer *b,int bn){if(!unique_indices(a,an)||!unique_indices(b,bn))return 0;for(int i=0;i<an;i++){int j=locate(b,bn,(const char*)row(a,i));if(j<0||list_index(row(a,i))!=list_index(row(b,j)))return 0;}return 1;}
static inline int known_indices(const Buffer *b,int n,unsigned lo,unsigned wi){int l=locate(b,n,"lo0"),w=locate(b,n,"wlan0");return l>=0&&w>=0&&lo&&wi&&lo!=wi&&list_index(row(b,l))==lo&&list_index(row(b,w))==wi;}
static inline unsigned own_index(const Buffer *base,int n,const Buffer *a,int an,const Buffer *b,int bn,const uint8_t mac[6]){int i=added_other0(base,n,a,an),j=added_other0(base,n,b,bn);if(i<0||j<0||!stable_names(a,an,b,bn)||!preserved_indices(base,n,a,an)||!preserved_indices(base,n,b,bn)||!preserved_indices(a,an,b,bn))return 0;const uint8_t *p=row(a,i),*q=row(b,j);if(unique_mac(p,mac)!=0x50||unique_mac(q,mac)!=0x50||word(p+0x58)!=1280||word(q+0x58)!=1280||word(p+0x5c)!=1280||word(q+0x5c)!=1280)return 0;return list_index(p);}
#endif
