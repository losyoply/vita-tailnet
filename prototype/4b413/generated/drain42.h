#ifndef VT_DRAIN42_H
#define VT_DRAIN42_H
#include <stdint.h>
#include <string.h>
enum {D42_PEERS=5,D42_WAIT,D42_READY,D42_FAIL};
typedef struct {
 uint64_t rx[D42_PEERS],tx[D42_PEERS],offered[D42_PEERS],injected[D42_PEERS],dropped[D42_PEERS];
 uint64_t rejected,policy_drops,cancelled_manager,cancelled_edge;unsigned count,empty;
} V42Snapshot;
typedef struct {uint64_t begin,last,anchor;V42Snapshot observed;unsigned have,ready,failed;} Drain42;
static inline int d42_same(const V42Snapshot *a,const V42Snapshot *b){
 return a->empty&&b->empty&&a->count&&a->count<=D42_PEERS&&a->count==b->count&&
  !memcmp(a->rx,b->rx,sizeof a->rx)&&!memcmp(a->tx,b->tx,sizeof a->tx)&&
  !memcmp(a->offered,b->offered,sizeof a->offered)&&!memcmp(a->injected,b->injected,sizeof a->injected)&&
  !memcmp(a->dropped,b->dropped,sizeof a->dropped)&&a->rejected==b->rejected&&a->policy_drops==b->policy_drops&&a->cancelled_manager==b->cancelled_manager&&a->cancelled_edge==b->cancelled_edge;
}
static inline void d42_begin(Drain42 *s,uint64_t now){memset(s,0,sizeof *s);s->begin=s->last=now;}
static inline int d42_fail(Drain42 *s){s->failed=1;s->ready=0;return D42_FAIL;}
static inline int d42_poll(Drain42 *s,uint64_t now,int valid,int idle,const V42Snapshot *v){
 if(s->failed||s->ready||now<s->last||now<s->begin||now-s->begin>=5000||valid<0||valid>1||(valid&&(!v||!v->count||v->count>D42_PEERS)))return d42_fail(s);
 if(now-s->last>100)s->have=0;
 s->last=now;
 if(!valid||!idle||!v->empty){s->have=0;return D42_WAIT;}
 if(!s->have||!d42_same(&s->observed,v)){s->have=1;s->anchor=now;s->observed=*v;}
 if(now-s->anchor>=250){s->ready=1;return D42_READY;}return D42_WAIT;
}
static inline int d42_commit(Drain42 *s,uint64_t now,int ack,int idle,const V42Snapshot *v){
 if(s->failed||!s->ready||!ack||!idle||!v||now<s->last||now-s->last>=2000||now-s->begin>=7000||!d42_same(&s->observed,v))return d42_fail(s);
 return D42_READY;
}
#endif
