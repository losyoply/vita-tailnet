#ifndef VT41_LENT_ROUTE_H
#define VT41_LENT_ROUTE_H
#include <stdint.h>
/* Trusted kernel start/worker interface. Caller owns scratch only for
 * duration of vt41RouteService syscall, never a persistent user pointer. */
int vr_lent_open(uint32_t pid,uint64_t owner);
int vr_lent_capture(uint64_t owner);
int vr_lent_live(uint64_t owner,unsigned *idx);
int vr_lent_restore(void);
int vr_lent_quiesced(void);
int vt41RouteService(void *buf,uint32_t size);
#endif
