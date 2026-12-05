#ifndef VT_RESUME_FLAG_READ_H
#define VT_RESUME_FLAG_READ_H
#include "../4b367/flag_contract.h"
/* The existing idle ABI allows upper-word bits only when the known
 * resident interface is independently observed DOWN with the same flags.
 * For UP, keep the original strict full-word contract. */
static inline uint32_t resume_flag_expected(uint32_t initial,uint32_t shell){return vi_down_verified(initial,shell)?shell:0;}
static inline int resume_flag_pair(const RI *a,const RI *b,const FlagObservation *x,const FlagObservation *y,uint32_t shell){
 return a&&b&&x&&y&&x->valid&&y->valid&&x->raw==y->raw&&ri_same(a,b)&&a->flags==b->flags&&a->flags==shell;
}
#endif
