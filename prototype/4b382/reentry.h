#ifndef VT_REENTRY_H
#define VT_REENTRY_H
#include "../4b2f2/final-identity.h"
/* Reconstruct a fresh user-side baseline from two read-only snapshots.
 * This is not kernel admission: the resident kernel must independently
 * have proved the prior session reusable, with matching driver identity. */
static inline unsigned reentry_baseline(Buffer *out,int *count,const Buffer *a,int an,const Buffer *b,int bn,const uint8_t mac[6],unsigned wifi){
 if(!out||!count||!wifi||an<3||!unique_indices(a,an)||!unique_indices(b,bn)||!stable_names(a,an,b,bn)||!preserved_indices(a,an,b,bn))return 0;
 int w=locate(a,an,"wlan0"),l=locate(a,an,"lo0"),i=locate(a,an,"other0");
 if(w<0||l<0||i<0||list_index(row(a,w))!=wifi)return 0;
 for(unsigned k=1;k<8;k++){char name[]="other0";name[5]='0'+k;if(locate(a,an,name)>=0)return 0;}
 prepare(out);unsigned n=0;
 for(int j=0;j<an;j++)if(j!=i){memcpy(out->data+n*STRIDE,row(a,j),STRIDE);n++;}
 unsigned idx=final_index(out,n,a,an,b,bn,mac);
 if(!idx||idx==wifi)return 0;
 *count=(int)n;return idx;
}
static inline int reentry_allowed(int title_ok,int same_pid,int reusable,int idle_phase,int gate_drained){
 return title_ok&&(same_pid||(reusable&&idle_phase&&gate_drained));
}
#endif
