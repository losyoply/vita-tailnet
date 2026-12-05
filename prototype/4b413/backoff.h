#ifndef VT_RETRY_BACKOFF_H
#define VT_RETRY_BACKOFF_H
#include <stdint.h>
typedef struct {unsigned fast;} RetryBackoff;
/* Slow/long sessions are ordinary network changes, not a retry storm.
 * For short sessions, 1,2,4,8,16,30 seconds; no exponential overflow. */
static inline uint64_t retry_delay(RetryBackoff *b,uint64_t start,uint64_t end){
 if(end<start)return UINT64_MAX;
 if(end-start>=30000000ULL){b->fast=0;return 0;}
 if(b->fast<6)b->fast++;
 return b->fast==6?30000000ULL:(1000000ULL<<(b->fast-1));
}
static inline int retry_delay_ready(uint64_t begin,uint64_t now,uint64_t delay){
 return delay!=UINT64_MAX&&now>=begin&&now-begin>=delay;
}
#endif
