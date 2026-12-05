#ifndef VT_SCOPE_REFRESH_H
#define VT_SCOPE_REFRESH_H
#include <stdint.h>
#include "../4b31b/fresh.h"
/* Revalidate before each native operation, not after taking a firmware
 * packet handle. Refresh only a valid but aging proof, never bypass a
 * failed identity/route check, stopped channel or clock regression. */
enum {SR_USE=0,SR_REFRESH=1,SR_DENY=-1};
static inline int sr_decide(unsigned valid,int identity_ok,uint64_t at,uint64_t now){
 if(!valid||!identity_ok||now<at)return SR_DENY;
 return now-at>FR_PREP?SR_REFRESH:SR_USE;
}
static inline int sr_proof_ok(unsigned index,unsigned expected,uint64_t begin,uint64_t end,int identity_ok){
 return identity_ok&&index&&(!expected||index==expected)&&end>=begin&&end-begin<=FR_MAX;
}
#endif
