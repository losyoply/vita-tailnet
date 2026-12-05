#ifndef VT_NATIVE_EDGE_H
#define VT_NATIVE_EDGE_H
#include "frame-if.h"
/* Whole-operation boundary: a backend must either copy/transfer the packet
 * or quarantine it. The caller never receives a native packet pointer.
 * On a non-EAGAIN error, do not retry or assume ownership was retained. */
struct edge_ops {
 int (*pull)(void *,uint8_t *,size_t,size_t *);
 int (*inject)(void *,const uint8_t *,size_t);
 void *ctx;
};
struct native_edge {
 struct vf_if frame;
 struct vf_io io;
 struct edge_ops backend;
 uint8_t padded[64];
 unsigned started,fault;
};
int edge_start(struct native_edge *,const struct edge_ops *,const struct vr_plan *,struct vt_ipc *,uint32_t,uint32_t,const uint8_t[6],const uint8_t[6]);
void edge_stop(struct native_edge *,struct vt_ipc *);
int edge_drain(struct native_edge *,const struct vr_plan *,struct vt_ipc *,unsigned *);
int edge_receive(struct native_edge *,const struct vr_plan *,struct vt_ipc *);
#endif
