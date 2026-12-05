#ifndef VT_SAMPLE_REFRESH_H
#define VT_SAMPLE_REFRESH_H
#include <stdint.h>
#include "../4b3fd/wake_relink.h"
/* Refresh only while a bounded request for the same completed wake exists. */
static inline int srq_live(uint32_t word,uint32_t requested,uint32_t now,uint32_t start){
 return (word&3u)==2u&&word==requested&&now&&start&&now>=start&&now-start<8u;
}
static inline int srq_match(int state,uint32_t ip,uint32_t gw,uint32_t idx,uint32_t old_ip,uint32_t old_gw,uint32_t old_idx,uint32_t flags){
 return state==3&&ip&&gw&&idx&&ip==old_ip&&gw==old_gw&&idx==old_idx&&
  (flags>>16)!=0xffffu&&((flags>>16)&0x41u)==0x41u&&wl_flags(flags&0xffffu);
}
#endif
