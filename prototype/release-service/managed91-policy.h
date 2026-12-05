#ifndef VT_MANAGED91_POLICY_H
#define VT_MANAGED91_POLICY_H
#include <stdint.h>
/* An interrupted wake can be retried only before ambiguous route/alias
 * mutation. A later power generation never inherits a previous gate. */
enum { M91_FATAL, M91_RETRY_WAKE };
static inline unsigned m91_interrupted(uint32_t target,int observed,int mutating,int stopped){
 return observed>=0&&((uint32_t)observed>>3)>(target>>3)&&!mutating&&!stopped?M91_RETRY_WAKE:M91_FATAL;
}
static inline int m91_new_candidate(uint32_t prior,uint32_t last,uint32_t now){
 return (now&7u)==6u&&(now>>3)>(prior>>3)&&(now>>3)>(last>>3);
}
#endif
