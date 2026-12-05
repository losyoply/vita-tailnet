#ifndef VT_VITA_MULTI_LIFE_H
#define VT_VITA_MULTI_LIFE_H
#include "life.h"
/* Trusted kernel worker calls arm/poll/offer/step/native/stop only. It
 * owns g/r and config for their entire lifetime; no mutation outside this
 * mutex. No route discovery or native frame injection in this probe. */
int vl_arm(GManager *,const struct vr_plan *,uint32_t,const uint8_t[16]);
int vl_poll(void);
int vl_step(void);
int vl_offer(const uint8_t *,size_t);
int vl_native(uint32_t,GEvent *);
int vl_stop(void);
int vl_stopped(void);
/* errno-style statuses: EBUSY lock contention, EAGAIN queue wait. */
int vt41Bind(void *,uint32_t);
int vt41Exchange(void *,uint32_t);
int vt41Close(void);
#endif
