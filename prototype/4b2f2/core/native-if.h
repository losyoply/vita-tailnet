/* Native driver boundary candidate. All operations on one serialized worker,
 * no lock held across backend calls. No actual attach backend provided. */
#ifndef VT_NATIVE_IF_H
#define VT_NATIVE_IF_H
#include "frame-if.h"
enum vn_state {VN_NEW,VN_PINNED,VN_IDENTIFIED,VN_RUNNING};
struct vn_identity {uint32_t index;uintptr_t descriptor;uint8_t mac[6];};
struct vn_ops {
 int (*attach)(void *,struct vf_driver *);
 int (*identify)(void *,struct vn_identity *);
 int (*mtu)(void *,unsigned);
 int (*dequeue)(void *,void **); /* 0 owns packet, EAGAIN no packet */
 int (*read)(void *,void *,uint8_t *,size_t,size_t *);
 int (*alloc)(void *,size_t,void **);
 int (*write)(void *,void *,const uint8_t *,size_t);
 void (*free)(void *,void *);
 /* ownership transfers on every publish invocation, even error */
 int (*publish)(void *,void *);
 int (*signal)(void *);
 void *ctx;
};
struct vn {struct vf_driver driver;const struct vn_ops *ops;enum vn_state state;struct vn_identity id;int pending_signal,attach_ok;};
int vn_attach(struct vn *,const struct vn_ops *,int firmware_verified,int layout_verified,const uint8_t mac[6]);
int vn_identify(struct vn *);
int vn_start(struct vn *);
void vn_stop(struct vn *);
int vn_can_unload(const struct vn *);
int vn_pull(void *,uint8_t *,size_t,size_t *);
int vn_inject(void *,const uint8_t *,size_t);
int vn_flush_signal(struct vn *);
/* Read-only strict PF_ROUTE reply classification; exact tuple is NOT proof
 * of ownership. Never authorize route deletion based on this result. */
enum vn_route_match {VN_ROUTE_UNCERTAIN,VN_ROUTE_OTHER,VN_ROUTE_TUPLE};
enum vn_route_match vn_route_read(const uint8_t *,size_t,uint32_t seq,uint32_t pid,const struct vr_entry *);
#endif
