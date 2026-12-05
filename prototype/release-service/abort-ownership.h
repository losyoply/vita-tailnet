#ifndef VT_ABORT_OWNERSHIP_H
#define VT_ABORT_OWNERSHIP_H
#include <stdint.h>
/* All operations serialized by caller. Descriptor numbers are reusable;
 * never issue cancellation based on a bare descriptor or stale epoch. */
enum { AO_SOCKET=1, AO_EPOLL, AO_RESOLVER, AO_CAP=32 };
typedef struct {uint32_t generation,serial;int id;unsigned kind;} AOTicket;
typedef struct {AOTicket t;unsigned active,waiting,pinned,closing;} AOEntry;
typedef struct {uint32_t generation,next;AOEntry e[AO_CAP];} AORegistry;
static inline int ao_same(AOTicket a,AOTicket b){return a.serial&&a.generation==b.generation&&a.serial==b.serial&&a.id==b.id&&a.kind==b.kind;}
static inline AOEntry *ao_find(AORegistry *r,AOTicket t){for(unsigned i=0;i<AO_CAP;i++)if(r->e[i].active&&ao_same(r->e[i].t,t))return &r->e[i];return 0;}
static inline int ao_epoch(AORegistry *r,uint32_t gen){if(!gen||gen<=r->generation)return 0;for(unsigned i=0;i<AO_CAP;i++)if(r->e[i].active)return 0;r->generation=gen;return 1;}
static inline AOTicket ao_add(AORegistry *r,unsigned kind,int id){AOTicket bad={0};if(!r->generation||id<0||kind<AO_SOCKET||kind>AO_RESOLVER||r->next==UINT32_MAX)return bad;AOEntry *empty=0;for(unsigned i=0;i<AO_CAP;i++){AOEntry *e=&r->e[i];if(e->active&&e->t.id==id&&e->t.kind==kind)return bad;if(!e->active&&!empty)empty=e;}if(!empty)return bad;*empty=(AOEntry){.t={r->generation,++r->next,id,kind},.active=1};return empty->t;}
static inline int ao_begin(AORegistry *r,AOTicket t){AOEntry *e=ao_find(r,t);if(!e||e->closing||e->pinned||e->waiting)return 0;e->waiting=1;return 1;}
/* A socket can legitimately have simultaneous RX and TX. Close and abort
 * pin the entire incarnation; neither may race descriptor reuse. */
static inline int ao_begin_shared(AORegistry *r,AOTicket t){AOEntry *e=ao_find(r,t);if(!e||e->closing||e->pinned||e->waiting==UINT32_MAX)return 0;e->waiting++;return 1;}
static inline int ao_pin_abort(AORegistry *r,AOTicket t,uint32_t gen){AOEntry *e=ao_find(r,t);if(!e||gen!=r->generation||t.generation!=gen||!e->waiting||e->closing||e->pinned)return 0;e->pinned=1;return 1;}
static inline int ao_return(AORegistry *r,AOTicket t){AOEntry *e=ao_find(r,t);if(!e||!e->waiting)return 0;e->waiting--;return 1;}
static inline int ao_unpin(AORegistry *r,AOTicket t){AOEntry *e=ao_find(r,t);if(!e||!e->pinned)return 0;e->pinned=0;return 1;}
static inline int ao_begin_close(AORegistry *r,AOTicket t){AOEntry *e=ao_find(r,t);if(!e||e->waiting||e->pinned||e->closing)return 0;e->closing=1;return 1;}
/* A failed close remains quarantined, not reusable. */
static inline int ao_closed(AORegistry *r,AOTicket t,unsigned verified){AOEntry *e=ao_find(r,t);if(!e||!e->closing||!verified)return 0;*e=(AOEntry){0};return 1;}
#endif
