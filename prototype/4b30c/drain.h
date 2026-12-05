#ifndef VT41_DRAIN_H
#define VT41_DRAIN_H
#include "contract.h"
/* Trusted serialized snapshots: all stages, both directions, both peers.
 * Counters are high-water sequences, not estimates from socket idle time. */
typedef struct {uint64_t rx[2],tx[2],offered[2],injected[2];unsigned empty;} V41Snapshot;
typedef struct {uint64_t local_at,peer_at,quiet,last_good;V41Snapshot last;unsigned local,peer,anchor,ready,failed;} V41Drain;
/* snapshot: 0 busy/unobserved, 1 valid. Caller supplies actual local done,
 * independent exact done+close records for both peers, and native idle. */
static inline int vd_poll(V41Drain *d,uint64_t now,int local,int a,int b,int snap,const V41Snapshot *s,int native_idle,int fault){
 if(!d||d->failed)return -1;
 if(fault||(d->local&&(!local||now<d->local_at))||(d->peer&&(!a||!b||now<d->peer_at))||(d->anchor&&now<d->last_good)){d->failed=1;d->ready=0;return -1;}
 d->ready=0;if(!local)return 0;if(!d->local){d->local=1;d->local_at=now;}
 if(!d->peer){if(now-d->local_at>=30000){d->failed=1;return -1;}if(!a||!b)return 0;d->peer=1;d->peer_at=now;}
 if(now-d->peer_at>=15000||snap<0||snap>1||(snap&&!s)){d->failed=1;return -1;}
 if(!native_idle){d->anchor=0;return 0;}if(!snap){if(d->anchor&&now-d->last_good>100)d->anchor=0;return 0;}if(!s->empty){d->anchor=0;return 0;}
 if(!d->anchor||now-d->last_good>100||memcmp(d->last.rx,s->rx,sizeof s->rx)||memcmp(d->last.tx,s->tx,sizeof s->tx)||memcmp(d->last.offered,s->offered,sizeof s->offered)||memcmp(d->last.injected,s->injected,sizeof s->injected)){d->anchor=1;d->quiet=now;d->last=*s;}
 d->last_good=now;if(now-d->quiet>=250)d->ready=1;return d->ready?1:0;
}
#endif
