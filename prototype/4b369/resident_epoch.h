#ifndef VT_RESIDENT_EPOCH_H
#define VT_RESIDENT_EPOCH_H
#include <stdint.h>
#include <errno.h>
/* The interface descriptor and firmware-owned packet allocations have boot
 * lifetime. A transport epoch is shorter. Never reset callback counters,
 * detach the interface, or free a packet already handed to net_ps.
 * This is not evidence that firmware RX has drained. */
enum {RE_COLD,RE_PREPARING,RE_LIVE,RE_IDLE,RE_QUARANTINE};
typedef struct {unsigned state;uint32_t stop_base;uint64_t epoch;unsigned index;uint32_t idle_flags;} ResidentEpoch;
static inline int re_first(ResidentEpoch *e,uint32_t stops){
 if(!e||e->state!=RE_COLD||stops)return ESTALE;
 e->state=RE_PREPARING;e->epoch=1;e->stop_base=stops;return 0;
}
static inline int re_stable(const ResidentEpoch *e,uint32_t stops){
 return e&&(e->state==RE_PREPARING||e->state==RE_LIVE)&&stops==e->stop_base;
}
static inline int re_live(ResidentEpoch *e,unsigned index,uint32_t stops){
 if(!e||e->state!=RE_PREPARING||!index||(e->index&&e->index!=index)||!re_stable(e,stops))return ESTALE;
 e->index=index;e->state=RE_LIVE;return 0;
}
static inline int re_idle(ResidentEpoch *e,unsigned index,uint32_t flags,uint32_t stops,int verified){
 if(!e||e->state!=RE_LIVE||!verified||!index||e->index!=index||
    e->stop_base==UINT32_MAX||stops<=e->stop_base||
    (flags!=0x8802u&&flags!=0x8c02u)){if(e)e->state=RE_QUARANTINE;return ESTALE;}
 e->state=RE_IDLE;e->stop_base=stops;e->idle_flags=flags;return 0;
}
static inline int re_resume(ResidentEpoch *e,unsigned index,uint32_t flags,uint32_t stops,int verified){
 if(!e||e->state!=RE_IDLE||!verified||e->index!=index||e->idle_flags!=flags||e->stop_base!=stops||e->epoch==UINT64_MAX){if(e)e->state=RE_QUARANTINE;return ESTALE;}
 ++e->epoch;e->state=RE_PREPARING;return 0;
}
static inline void re_quarantine(ResidentEpoch *e){if(e)e->state=RE_QUARANTINE;}
#endif
