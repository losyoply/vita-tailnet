#ifndef VT_DRAIN_SESSION_H
#define VT_DRAIN_SESSION_H
#include <stdint.h>
#include <string.h>
#include "../4b30c/drain.h"
/* This proves a bounded, stable observation of the software queues only.
 * No claim about firmware-owned RX buffers, and no rearm authorization. */
enum { SD_WAIT,SD_READY,SD_FAIL };
typedef struct {uint64_t begin,last,anchor;V41Snapshot observed;unsigned have,ready,failed;} SessionDrain;
static inline int sd_same(const V41Snapshot *a,const V41Snapshot *b){return a->empty&&b->empty&&!memcmp(a->rx,b->rx,sizeof a->rx)&&!memcmp(a->tx,b->tx,sizeof a->tx)&&!memcmp(a->offered,b->offered,sizeof a->offered)&&!memcmp(a->injected,b->injected,sizeof a->injected);}
static inline void sd_begin(SessionDrain *s,uint64_t now){memset(s,0,sizeof *s);s->begin=s->last=now;}
static inline int sd_fail(SessionDrain *s){s->failed=1;s->ready=0;return SD_FAIL;}
static inline int sd_poll(SessionDrain *s,uint64_t now,int valid,int idle,const V41Snapshot *v){
 if(s->failed||s->ready||now<s->last||now<s->begin||now-s->begin>=5000||valid<0||valid>1||(valid&&!v))return sd_fail(s);
 if(now-s->last>100)s->have=0;
 s->last=now;
 if(!valid||!idle||!v->empty){s->have=0;return SD_WAIT;}
 if(!s->have||!sd_same(&s->observed,v)){s->have=1;s->anchor=now;s->observed=*v;}
 if(now-s->anchor>=250){s->ready=1;return SD_READY;}return SD_WAIT;
}
static inline int sd_commit(SessionDrain *s,uint64_t now,int ack,int idle,const V41Snapshot *v){
 if(s->failed||!s->ready||!ack||!idle||!v||now<s->last||now-s->last>=2000||now-s->begin>=7000||!sd_same(&s->observed,v))return sd_fail(s);
 return SD_READY;
}
#endif
