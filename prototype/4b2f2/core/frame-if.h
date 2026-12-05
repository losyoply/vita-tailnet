/* Serialized worker-side Ethernet adapter. No native driver is registered. */
#ifndef VT_FRAME_IF_H
#define VT_FRAME_IF_H
#include "route-plan.h"
#include "ipc.h"
#define VF_MAX (14u+MP_MTU)
#define VF_BATCH 4u
struct vf_io {
    /* pull: 0 frame copied, EAGAIN empty; consumes frame on successful copy.
     * inject: copies frame synchronously, no retained pointers. */
    int (*pull)(void *,uint8_t *,size_t,size_t *);
    int (*inject)(void *,const uint8_t *,size_t);
    void *ctx;
};
struct vf_if {
    uint64_t epoch,route_owner,session;
    uint32_t local,ifindex;
    uint8_t mac[6],peer_mac[6];
    int enabled;
    uint8_t frame[VF_MAX],reply[VF_MAX];
    struct cfg_event event;
    struct vt_msg wire;
};
int vf_start(struct vf_if *,const struct vr_plan *,const struct vt_ipc *,uint32_t local,uint32_t ifindex,const uint8_t mac[6],const uint8_t peer[6]);
void vf_stop(struct vf_if *);
int vf_output(struct vf_if *,const struct vr_plan *,struct vt_ipc *,const uint8_t *,size_t,const struct vf_io *);
int vf_drain(struct vf_if *,const struct vr_plan *,struct vt_ipc *,const struct vf_io *,unsigned *processed);
int vf_receive(struct vf_if *,const struct vr_plan *,struct vt_ipc *,const struct vf_io *);
/* Descriptor candidate only. Native callbacks do not call net_ps or crypto. */
struct vf_driver {uint32_t desc[32] __attribute__((aligned(16)));volatile unsigned flags;};
enum {VF_LINK=1,VF_KICK=2,VF_CHANGED=4};
int vf_driver_prepare(struct vf_driver *,int verified_firmware,int verified_layout,const uint8_t mac[6]);
unsigned vf_driver_flags(struct vf_driver *);
#endif
