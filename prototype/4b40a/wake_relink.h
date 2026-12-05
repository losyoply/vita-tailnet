#ifndef VT_WAKE_RELINK_H
#define VT_WAKE_RELINK_H
#include <stdint.h>
enum { WL_SKIP, WL_HEALTHY, WL_LINK, WL_DUPLICATE, WL_SENT, WL_UNVERIFIED, WL_EVENT_FAILED, WL_SAMPLE_TIMEOUT, WL_ALREADY_DOWN };
/* Independent Shell flags and two retained descriptor reads must agree.
 * Link-up is for an already-UP interface, never an admin UP request. */
static inline int wl_flags(uint32_t f){return f<=0xffffu&&f!=0xffffu&&(f&0x8802u)==0x8802u;}
static inline int wl_ready(uint32_t f){return wl_flags(f)&&(f&0x41u)==0x41u&&!(f&0x400u);}
static inline unsigned wl_decide(uint32_t word,uint32_t owner,uint32_t attempted,int proof,uint32_t a,uint32_t b,uint32_t shell){
 if(!proof||(word&3u)!=2u||word<=owner||!wl_flags(a)||a!=b||a!=shell||!(a&1u))return WL_SKIP;
 if(wl_ready(a))return WL_HEALTHY;
 if(attempted==word)return WL_DUPLICATE;
 return WL_LINK;
}
static inline int wl_fresh(uint64_t now,uint64_t at){return at&&now>=at&&now-at<=5000u;}
#endif
