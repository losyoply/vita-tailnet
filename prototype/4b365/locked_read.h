#ifndef VT_LOCKED_READ_H
#define VT_LOCKED_READ_H
#include <stdint.h>
/* Only categories and OS return codes are logged, never addresses. */
enum { LR_OWNER=14, LR_UID=15, LR_BASE=16, LR_SIZE=17, LR_TYPE=18,
       LR_TRANSLATE=19, LR_PHYSICAL=20, LR_PRE_TRANSLATE=21 };
typedef struct { int32_t uid; uintptr_t base; uint32_t size,type; } LRProof;
static inline unsigned lr_compare(const LRProof *a,const LRProof *b){
 if(a->uid!=b->uid)return LR_UID;
 if(a->base!=b->base)return LR_BASE;
 if(a->size!=b->size)return LR_SIZE;
 if(a->type!=b->type)return LR_TYPE;
 return 0;
}
static inline unsigned lr_translate(int rc,uintptr_t a,uintptr_t b){
 if(rc!=0)return LR_TRANSLATE;
 return a!=b?LR_PHYSICAL:0;
}
#endif
