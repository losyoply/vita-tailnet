#ifndef VT_OFFLINE_FLOW_H
#define VT_OFFLINE_FLOW_H
#include <stdint.h>
/* One stopped session, one retirement transaction. Read-only readiness
 * is retried; after the first mutation no automatic replay is permitted.
 * Cancellation prevents rearm, never abandons required cleanup. */
enum { OF_WAIT,OF_CHECK,OF_MUTATE,OF_VERIFY,OF_DONE,OF_FAILED };
enum { OF_PENDING,OF_READY,OF_COMPLETE,OF_DENY };
enum { OF_NET_UNKNOWN,OF_NET_DOWN,OF_NET_UP };
enum { OF_PROBE_UNKNOWN,OF_PROBE_READY,OF_PROBE_CONFLICT };
typedef struct {
 uint64_t start,last,stable_since;
 unsigned phase,samples,cancelled;
} OfflineFlow;
static inline void of_begin(OfflineFlow *f,uint64_t now){
 *f=(OfflineFlow){.start=now,.last=now,.phase=OF_WAIT};
}
static inline unsigned of_observe(OfflineFlow *f,uint64_t now,int owner,
 unsigned net,unsigned probe,int cancel){
 if(cancel)f->cancelled=1;
 if(f->phase==OF_DONE)return OF_COMPLETE;
 if(f->phase==OF_FAILED)return OF_DENY;
 if(!owner||now<f->last||now-f->start>=590000u||
    f->phase>=OF_MUTATE||probe==OF_PROBE_CONFLICT){
  f->phase=OF_FAILED;return OF_DENY;
 }
 f->last=now;
 if(net!=OF_NET_UP||probe!=OF_PROBE_READY){
  f->phase=OF_WAIT;f->samples=0;f->stable_since=0;return OF_PENDING;
 }
 if(!f->samples){f->samples=1;f->stable_since=now;f->phase=OF_CHECK;}
 else if(f->samples<3)f->samples++;
 if(f->samples<3||now-f->stable_since<1000u)return OF_PENDING;
 f->phase=OF_MUTATE;return OF_READY;
}
static inline int of_mutation_done(OfflineFlow *f,int ok){
 if(f->phase!=OF_MUTATE||!ok){f->phase=OF_FAILED;return 0;}
 f->phase=OF_VERIFY;return 1;
}
static inline int of_verified(OfflineFlow *f,int independent){
 if(f->phase!=OF_VERIFY||!independent){f->phase=OF_FAILED;return 0;}
 f->phase=OF_DONE;return 1;
}
#endif
