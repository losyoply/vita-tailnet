#ifndef VT_REPORTER_HEALTH_H
#define VT_REPORTER_HEALTH_H
#include <stdint.h>
/* One-second monotonic ticks. Zero means no authenticated poll.
 * Do not allow stale or future reports, including clock rollback. */
#define VT_REPORTER_MAX_AGE 5u
static inline uint32_t rh_tick(uint64_t us){
 uint64_t s=us/1000000u;
 return s>=UINT32_MAX?0:(uint32_t)s+1u;
}
static inline int rh_fresh(uint32_t now,uint32_t last){
 return now&&last&&now>=last&&now-last<VT_REPORTER_MAX_AGE;
}
#endif
