#ifndef VT_MANAGED86_LEASE_H
#define VT_MANAGED86_LEASE_H
#include <stdint.h>
/* Independent owner watchdog, serial never reused within one native epoch.
 * Only the kernel lock owner may mutate this record. */
typedef struct {uint32_t serial,pid;uint64_t last;unsigned retired;} M86Lease;
static inline int m86_touch(M86Lease *l,uint32_t pid,uint32_t serial,uint64_t now){if(!l||!pid||!serial||!now||serial!=l->serial||(l->pid&&l->pid!=pid)||now<l->last)return 0;l->pid=pid;l->last=now;return 1;}
static inline int m86_live(const M86Lease *l,uint64_t now){return l->last&&now>=l->last&&now-l->last<=60000000ull;}
static inline int m86_next(M86Lease *l,uint32_t pid,uint32_t serial,uint64_t now,unsigned proof){if(!proof||!l->retired||l->serial==UINT32_MAX||l->pid!=pid||l->serial!=serial||!m86_live(l,now))return 0;l->serial++;l->retired=0;l->last=now;return 1;}
#endif
