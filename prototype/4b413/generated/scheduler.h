#ifndef VT_MULTI_SCHEDULER_H
#define VT_MULTI_SCHEDULER_H
#include "route-plan.h"
#include "packet.h"
/* Serialized trusted owner, not a new syscall ABI. Route plan is a model;
 * caller must provide current authoritative ownership before actual I/O. */
enum { GM_CAP=4,GM_TTL_MS=15000 };
typedef struct {uint64_t expiry;uint16_t len;uint8_t bytes[MP_MTU];} GSlot;
typedef struct {uint32_t ip;uint8_t key[32];unsigned head,count;GSlot slot[GM_CAP];} GPeer;
/* One zero-initialized GManager for the serialized owner lifetime. Keep
 * lease high-water on stop; never reset/reuse it while old events exist. */
typedef struct {uint64_t lease,epoch,route_owner;uint32_t local,ifindex;unsigned active,count,cursor,closing;GPeer peer[MP_PEERS];uint64_t queued,emitted,expired,denied,full,waits,errors,cancelled;} GManager;
typedef struct {uint64_t lease,owner;struct cfg_event event;} GEvent;
int gm_start(GManager *,const struct vr_plan *);
void gm_stop(GManager *);
int gm_cancel_pending(GManager *,const struct vr_plan *,uint64_t);
int gm_offer(GManager *,const struct vr_plan *,const uint8_t *,size_t,uint64_t);
int gm_step(GManager *,const struct vr_plan *,uint64_t,GEvent *);
int gm_receive(GManager *,const struct vr_plan *,const uint8_t key[32],const uint8_t *,size_t,uint64_t,GEvent *);
int gm_current(GManager *,const struct vr_plan *,const GEvent *);
#endif
