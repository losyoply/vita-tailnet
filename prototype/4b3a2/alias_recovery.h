#ifndef VT_ALIAS_RECOVERY_H
#define VT_ALIAS_RECOVERY_H
#include <stdint.h>
#include <errno.h>
#include "../4b356/idle.h"
/* Recovery-only state machine. The plan originates in the retained kernel
 * journal. The adapter must hold an independent recovery reservation and
 * prove ownership, peer fallback, and unchanged underlay at every stage. */
enum { AR_NEW, AR_RUNNING, AR_DONE, AR_FAILED };
enum { AR_PRESENT=1, AR_ABSENT=0 };
typedef struct { uint32_t own,epoch; unsigned index,wifi; } ARPlan;
typedef struct { unsigned state; } ARProgress;
typedef struct {
 void *ctx;
 int (*guard)(void *,const ARPlan *,unsigned); /* before / after alias removal / final */
 int (*observe)(void *,const ARPlan *,unsigned *,uint32_t *);
 int (*remove)(void *,const ARPlan *);
 int (*down)(void *,const ARPlan *,uint16_t);
} AROps;
static inline int ar_valid(const ARPlan *p){return p&&p->epoch&&p->index&&p->index<=65535&&p->wifi&&p->wifi!=p->index&&(p->own&0xffc00000u)==0x64400000u;}
static inline int ar_restore(ARProgress *r,const ARPlan *p,const AROps *o){
 if(!r||r->state!=AR_NEW||!ar_valid(p)||!o||!o->guard||!o->observe||!o->remove||!o->down)return EINVAL;
 r->state=AR_RUNNING;unsigned alias=2;uint32_t flags=0;uint16_t target=0;
 if(!o->guard(o->ctx,p,0)||o->observe(o->ctx,p,&alias,&flags)||alias>AR_PRESENT||!vi_down_request(0x8802,flags,&target))goto fail;
 if(alias==AR_PRESENT){if(!o->guard(o->ctx,p,0)||o->remove(o->ctx,p))goto fail;}
 if(!o->guard(o->ctx,p,1)||o->observe(o->ctx,p,&alias,&flags)||alias!=AR_ABSENT||!vi_down_request(0x8802,flags,&target))goto fail;
 if(flags&VI_UP){if(!o->guard(o->ctx,p,1)||o->down(o->ctx,p,target))goto fail;}
 if(o->observe(o->ctx,p,&alias,&flags)||alias!=AR_ABSENT||!vi_down_verified(0x8802,flags)||!o->guard(o->ctx,p,2))goto fail;
 r->state=AR_DONE;return 0;
fail:r->state=AR_FAILED;return ESTALE;
}
#endif
