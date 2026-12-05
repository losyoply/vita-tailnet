#ifndef VT_DISPLAY_LIFECYCLE_H
#define VT_DISPLAY_LIFECYCLE_H
#include <stdint.h>
/* Presentation ownership is independent from whether the UI model changed. */
typedef struct {uint64_t last_loop,last_probe;unsigned overlay,needs_frame;} DisplayLife;
static inline void dl_tick(DisplayLife *d,uint64_t now){if(d->last_loop&&(now<d->last_loop||now-d->last_loop>350000ull))d->needs_frame=1;d->last_loop=now;}
static inline void dl_overlay(DisplayLife *d,unsigned overlay){if(d->overlay&&!overlay)d->needs_frame=1;d->overlay=!!overlay;}
static inline void dl_resume(DisplayLife *d){d->needs_frame=1;}
static inline int dl_probe_due(DisplayLife *d,uint64_t now){if(!d->last_probe||now<d->last_probe||now-d->last_probe>=250000ull){d->last_probe=now;return 1;}return 0;}
static inline void dl_presented(DisplayLife *d,int ok){d->needs_frame=!ok;}
#endif
