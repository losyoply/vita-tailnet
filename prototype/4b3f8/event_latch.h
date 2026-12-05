#ifndef VT_EVENT_LATCH_H
#define VT_EVENT_LATCH_H
#include <stdint.h>
/* One word published by system callback. Zero is no suspend seen.
 * Generation is never reused. Only a completed wake permits sampling;
 * cancelled early notices remain conservative pending further research. */
enum { EL_IDLE, EL_QUIET, EL_WAKE, EL_FAILED };
#define EL_MAX 0x1fffffffu
static inline uint32_t el_next(uint32_t old,int resume,unsigned event){
 unsigned p=old&3u,g=old>>2;
 if(p==EL_FAILED)return old;
 if(!resume){
  if(p==EL_QUIET)return old;
  if(g==EL_MAX)return (g<<2)|EL_FAILED;
  return ((g+1)<<2)|EL_QUIET;
 }
 if(event==0x400000u&&p==EL_QUIET)return (g<<2)|EL_WAKE;
 return old;
}
#endif
