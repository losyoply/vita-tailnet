#ifndef VT_MANAGED92_WATCHDOG_H
#define VT_MANAGED92_WATCHDOG_H
#include <stdint.h>
/* Independent observer: charge only sampled awake time in the same shell
 * generation. A deadline requests cancellation, never grants a lease or
 * declares routes clean. Time is modulo 2^32 milliseconds. */
enum { W92_TIMEOUT_MS=20000, W92_MAX_SAMPLE_MS=2000 };
typedef struct {uint32_t session,progress,sample,elapsed;int gate;unsigned armed,trip,sampled;} W92;
static inline void w92_arm(W92 *w,uint32_t session,int gate,uint32_t now){*w=(W92){.session=session,.gate=gate,.sample=now,.armed=session&&gate>=0,.sampled=1};}
static inline void w92_disarm(W92 *w,uint32_t session){if(w->session==session)w->armed=0;}
static inline void w92_progress(W92 *w,uint32_t session,int gate,uint32_t now){if(w->armed&&!w->trip&&w->session==session&&w->gate==gate){w->progress++;w->elapsed=0;w->sample=now;w->sampled=1;}}
static inline unsigned w92_observe(W92 *w,int gate,uint32_t now){
 if(!w->armed||w->trip)return 0;
 uint32_t dt=now-w->sample;w->sample=now;
 if(gate<0||gate!=w->gate||!w->sampled||dt>W92_MAX_SAMPLE_MS){w->sampled=gate>=0&&gate==w->gate;w->elapsed=0;return 0;}
 if(w->elapsed>=W92_TIMEOUT_MS-dt){w->elapsed=W92_TIMEOUT_MS;w->trip=1;return 1;}
 w->elapsed+=dt;return 0;
}
static inline unsigned w92_cancelled(const W92 *w,uint32_t session){return w->armed&&w->session==session&&w->trip;}
/* All positive proofs mandatory; cancellation is not retirement. A manual
 * stop wins even if an earlier retry was pending. */
enum { W92_HOLD,W92_OFF,W92_REBUILD };
static inline unsigned w92_recover(unsigned wanted,unsigned worker_gone,unsigned lease_revoked,unsigned routes_clean,unsigned alias_clean,unsigned generation_current){return worker_gone&&lease_revoked&&routes_clean&&alias_clean&&generation_current?(wanted?W92_REBUILD:W92_OFF):W92_HOLD;}
#endif
