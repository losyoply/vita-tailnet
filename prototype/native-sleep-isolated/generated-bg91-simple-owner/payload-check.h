#ifndef VT_PAYLOAD_CHECK_H
#define VT_PAYLOAD_CHECK_H
#include "packet-meta.h"
typedef struct { uintptr_t packet,segment,data; uint32_t size; } PayloadSpan;
typedef struct { int32_t uid; uintptr_t base; uint32_t size,type; } BlockProof;
#define VERIFIED_RW_TYPE 0x1020D006u
static inline int proof_rw(const BlockProof *p,uintptr_t addr,uint32_t n){return p&&p->uid>=0&&p->type==VERIFIED_RW_TYPE&&within_block(addr,n,p->base,p->size);}
static inline int proof_same(const BlockProof *a,const BlockProof *b){return a&&b&&a->uid==b->uid&&a->base==b->base&&a->size==b->size&&a->type==b->type;}
static inline int isolated(const PayloadSpan *a,const PayloadSpan *b){
 if(!a||!b||a->size!=64||b->size!=1434)return 0;
 const uintptr_t p[]={a->packet,a->segment,a->data,b->packet,b->segment,b->data};
 const uint32_t n[]={0x24,0x10,a->size,0x24,0x10,b->size};
 for(unsigned i=0;i<6;i++)for(unsigned j=i+1;j<6;j++)if(!disjoint(p[i],n[i],p[j],n[j]))return 0;
 return 1;
}
static inline uint8_t pattern(unsigned i,unsigned tag){return (uint8_t)((i*37u+tag*97u+0x5au)^(i>>3));}
/* Only caller-owned, unsubmitted packet data; caller establishes native permission and ABI gates. */
static inline void fill_pattern(volatile uint8_t *p,unsigned n,unsigned tag){for(unsigned i=0;i<n;i++)p[i]=pattern(i,tag);}
static inline int match_pattern(volatile const uint8_t *p,unsigned n,unsigned tag){for(unsigned i=0;i<n;i++)if(p[i]!=pattern(i,tag))return 0;return 1;}
static inline void clear_pattern(volatile uint8_t *p,unsigned n){for(unsigned i=0;i<n;i++)p[i]=0;}
static inline int cleared_pattern(volatile const uint8_t *p,unsigned n){for(unsigned i=0;i<n;i++)if(p[i])return 0;return 1;}
#endif
