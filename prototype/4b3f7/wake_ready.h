#ifndef VT_WAKE_READY_H
#define VT_WAKE_READY_H
#include <stdint.h>
/* Host-model only. Serialize events on a single lifecycle coordinator.
 * Kernel callback integration must publish an atomic inhibit immediately.
 * A readiness result permits a fresh read-only inspection, NOT route
 * mutation, native rearm, session reuse, or reopening the packet gate. */
enum { WR_ACTIVE, WR_QUIET, WR_WAIT_NET, WR_INSPECT, WR_FAILED };
enum { WR_NONE, WR_CHECK };
typedef struct {
 uint32_t generation, phase, samples, ip, gw, iface;
 uint64_t wake_at, last;
} WakeReady;
static inline int wr_valid_ipv4(uint32_t ip){
 return ip && (ip>>24)!=0 && (ip>>24)!=127 && (ip>>24)<224 &&
        (ip&0xffc00000u)!=0x64400000u &&
        (ip&0xffff0000u)!=0xa9fe0000u;
}
static inline void wr_suspend(WakeReady *s){
 if(s->phase==WR_FAILED||s->phase==WR_QUIET)return;
 if(s->generation==UINT32_MAX){s->phase=WR_FAILED;return;}
 s->generation++;s->phase=WR_QUIET;s->samples=0;
 s->ip=s->gw=s->iface=0;
}
static inline void wr_resume(WakeReady *s,uint64_t ms){
 if(s->phase!=WR_QUIET)return;
 s->wake_at=ms;s->last=ms;s->phase=WR_WAIT_NET;
}
/* The trusted shell caller and its expected identity must be checked by
 * the integrating kernel. A successful report must carry the requested
 * generation and a fresh connected IPv4/gateway/physical WLAN index.
 * No elapsed-time-only fallback. */
static inline unsigned wr_report(WakeReady *s,uint32_t gen,uint64_t ms,
 int connected,uint32_t ip,uint32_t gw,uint32_t iface){
 if(s->phase!=WR_WAIT_NET||gen!=s->generation)return WR_NONE;
 if(ms<s->last||ms<s->wake_at){s->phase=WR_FAILED;return WR_NONE;}
 if(!connected||!wr_valid_ipv4(ip)||!wr_valid_ipv4(gw)||!iface){
  s->samples=0;s->last=ms;return WR_NONE;
 }
 if(ms-s->wake_at<2000){s->samples=0;s->last=ms;return WR_NONE;}
 if(s->samples&&(ip!=s->ip||gw!=s->gw||iface!=s->iface||ms-s->last>1500))
  s->samples=0;
 if(s->samples&&ms-s->last<500)return WR_NONE;
 s->ip=ip;s->gw=gw;s->iface=iface;s->last=ms;
 if(++s->samples<3)return WR_NONE;
 s->phase=WR_INSPECT;return WR_CHECK;
}
static inline int wr_can_inspect(const WakeReady *s,uint32_t gen){
 return s->phase==WR_INSPECT&&s->generation==gen;
}
#endif
