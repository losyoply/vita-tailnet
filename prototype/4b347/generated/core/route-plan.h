/* Host-verifiable split-route transaction. Backend must prove ownership;
 * no real routing socket is opened by this code. Serialized worker only. */
#ifndef VT_ROUTE_PLAN_H
#define VT_ROUTE_PLAN_H
#include "config.h"
struct vr_entry {uint32_t dst,local,ifindex;uint64_t owner;};
struct vr_spec {uint32_t local,ifindex,wifi,mask,count,peers[MP_PEERS],endpoint_count,endpoints[8];};
/* Lookup exact /32 only, NOT longest-prefix route lookup. 0 absent,
 * 1 present (fill out), negative uncertain. add/remove return errno;
 * remove must atomically compare ownership, never delete foreign routes.
 * Owner tag is a MODEL requirement, not a native BSD route field. */
struct vr_backend {int (*lookup)(void *,uint32_t,struct vr_entry *);int (*add)(void *,const struct vr_entry *);int (*remove)(void *,const struct vr_entry *);void *ctx;};
struct vr_plan {struct vr_entry pending[MP_PEERS];unsigned count;uint64_t owner;int ready;};
int vr_apply(struct vr_plan *,const struct vr_spec *,uint64_t owner,const struct vr_backend *);
int vr_clear(struct vr_plan *,const struct vr_backend *);
int vr_contains(const struct vr_plan *,uint32_t ip);
/* Vita PF_ROUTE format, compile-only candidate, no network I/O. */
#define VR_MSG_SIZE 124u
int vr_message(const struct vr_entry *,unsigned type,uint32_t seq,uint8_t out[VR_MSG_SIZE]);
int vr_ack(const uint8_t *,size_t,unsigned type,uint32_t seq,uint32_t pid);
#endif
