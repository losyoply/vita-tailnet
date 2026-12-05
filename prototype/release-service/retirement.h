#ifndef VT_RELEASE_RETIREMENT_H
#define VT_RELEASE_RETIREMENT_H
#include "supervisor.h"
/* Single supervisor owner. Evidence is sampled afresh by device adapters,
 * not inferred from timeouts or a UI command. A retirement ticket identifies
 * old resources; the cleanup epoch is a separate authority, never a data
 * session. Zero mutation during sleep, stale epoch, or unknown ownership. */
enum { RT_IDLE,RT_FENCED,RT_DRAINED,RT_CLEANING,RT_DONE,RT_UNSAFE };
enum { RT_NOOP,RT_WAIT,RT_BEGIN_CLEAN,RT_REVOKE_CLEAN,RT_FINISHED,RT_BLOCKED };
typedef struct {RSTicket old;RSNetwork cleanup;unsigned phase;} Retirement;
typedef struct {RSNetwork now;unsigned native_revoked,workers_gone,transport_gone,descriptor_exact,alias_known,routes_known;} RTProof;
static inline int rt_same(RSNetwork a,RSNetwork b){return a.native==b.native&&a.shell==b.shell&&a.link==b.link;}
static inline int rt_ready(RSNetwork n){return n.ready==1&&n.link&&n.shell>=0&&((!n.native&&!n.shell)||((n.native&7u)==6u&&(n.shell&3)==2));}
static inline int rt_after(RSNetwork old,RSNetwork n){if(!rt_ready(n)||n.link<old.link)return 0;if(n.native==old.native)return n.shell==old.shell;return (n.native>>3)>(old.native>>3)&&n.shell>old.shell;}
static inline int rt_begin(Retirement *r,RSTicket old){if(!r||!old.serial||!rt_ready(old.network)||(r->phase!=RT_IDLE&&r->phase!=RT_DONE))return 0;*r=(Retirement){.old=old,.phase=RT_FENCED};return 1;}
static inline int rt_retired(RTProof p){return p.native_revoked==1&&p.workers_gone==1&&p.transport_gone==1;}
static inline int rt_owned(RTProof p){return p.descriptor_exact==1&&p.alias_known==1&&p.routes_known==1;}
static inline unsigned rt_poll(Retirement *r,RTProof p){
 if(!r)return RT_BLOCKED;
 if(r->phase==RT_IDLE)return RT_NOOP;
 if(r->phase==RT_DONE)return RT_FINISHED;
 if(r->phase==RT_UNSAFE)return RT_BLOCKED;
 if(r->phase==RT_CLEANING){if(!rt_after(r->old.network,p.now)||!rt_same(r->cleanup,p.now)||!rt_retired(p)||!rt_owned(p)){r->phase=RT_UNSAFE;return RT_REVOKE_CLEAN;}return RT_WAIT;}
 if(!rt_retired(p))return RT_WAIT;
 r->phase=RT_DRAINED;if(!rt_after(r->old.network,p.now))return RT_WAIT;
 if(!rt_owned(p)){r->phase=RT_UNSAFE;return RT_BLOCKED;}
 r->cleanup=p.now;r->phase=RT_CLEANING;return RT_BEGIN_CLEAN;
}
static inline int rt_mutate(const Retirement *r,RTProof p){return r&&r->phase==RT_CLEANING&&rt_after(r->old.network,p.now)&&rt_same(r->cleanup,p.now)&&rt_retired(p)&&rt_owned(p);}
static inline int rt_complete(Retirement *r,RTProof p,unsigned routes_restored,unsigned alias_safe){if(!r||r->phase!=RT_CLEANING)return 0;if(!rt_mutate(r,p)||routes_restored!=1||alias_safe!=1){r->phase=RT_UNSAFE;return 0;}r->phase=RT_DONE;return 1;}
#endif
