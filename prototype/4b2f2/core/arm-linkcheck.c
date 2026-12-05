/* Link-only experiment, not an installable or runnable kernel module. */
#include "config.h"
#include "ipc.h"
#include "route-plan.h"
#include "frame-if.h"
#include "native-if.h"
#include "native-edge.h"
static struct native_edge edge;
static struct vn native;
__attribute__((used)) unsigned char layout_native[sizeof(struct vn)];
static struct vf_if frameif;
static struct vf_driver driver;
static struct vt_ipc ipc;
static const uint8_t mac[6]={2,1,2,3,4,5},peer[6]={2,1,2,3,4,6};
__attribute__((used)) unsigned char layout_frameif[sizeof(struct vf_if)];
__attribute__((used)) unsigned char layout_driver[sizeof(struct vf_driver)];
static uint8_t rtmsg[VR_MSG_SIZE];
static struct vr_plan routes;
static struct vr_spec spec;
static int lookup(void *c,uint32_t ip,struct vr_entry *e){(void)c;(void)ip;(void)e;return -1;}
static int change(void *c,const struct vr_entry *e){(void)c;(void)e;return EIO;}
static const struct vr_backend backend={lookup,change,change,NULL};
extern int vt_vita_init(void),vt_vita_bind(int),vt_vita_online(int),vt_vita_request(void *,uint32_t),vt_vita_release(void),vt_vita_fini(void),vt_vita_tx(const struct cfg_event *),vt_vita_rx(struct vt_msg *);
static struct vt_msg msg;
__attribute__((used)) unsigned char layout_ipc[sizeof(struct vt_ipc)];
/* Static symbols expose target ABI sizes to nm, without allocating on device. */
__attribute__((used)) unsigned char layout_mc[sizeof(struct mc)];
__attribute__((used)) unsigned char layout_node[sizeof(struct mp_node)];
__attribute__((used)) unsigned char layout_event[sizeof(struct cfg_event)];
__attribute__((used)) unsigned char layout_snapshot[sizeof(struct cfg_snapshot)];
__attribute__((used)) unsigned char layout_queue[sizeof(struct mp_queue)];
static struct cfg_snapshot snapshot;
static struct cfg_event event;
static unsigned char secret[32], pub[32], packet[MP_MTU];
/* This is linked only to force resolution of all relevant wrapper symbols.
 * It deliberately has no valid keys, routes, hooks or real module lifecycle. */
int module_start(unsigned int args,void *argp){
    (void)args;(void)argp;
    int rc=cfg_init(0x64400001u,secret,pub);
    rc|=cfg_apply(&snapshot);rc|=cfg_enable(1);
    rc|=cfg_poll_wire(0x64400002u,cfg_epoch(),&event);
    rc|=cfg_send_ip(packet,sizeof packet,cfg_epoch(),&event);
    rc|=cfg_receive_wire(pub,packet,sizeof packet,cfg_epoch(),&event);
    rc|=cfg_sleep(1);rc|=cfg_revoke(2);cfg_close();
    rc|=vt_vita_init();rc|=vt_vita_bind(1);rc|=vt_vita_online(1);rc|=vt_vita_request(&msg,sizeof msg);rc|=vt_vita_tx(&event);rc|=vt_vita_rx(&msg);rc|=vt_vita_release();rc|=vt_vita_fini();
    rc|=vr_apply(&routes,&spec,1,&backend);rc|=vr_message(&routes.pending[0],1,1,rtmsg);rc|=vr_ack(rtmsg,sizeof rtmsg,1,1,1);rc|=vr_contains(&routes,1);rc|=vr_clear(&routes,&backend);
    unsigned processed;rc|=vf_driver_prepare(&driver,0,0,mac);rc|=vf_driver_flags(&driver);rc|=vf_start(&frameif,&routes,&ipc,1,1,mac,peer);rc|=vf_output(&frameif,&routes,&ipc,packet,sizeof packet,NULL);rc|=vf_drain(&frameif,&routes,&ipc,NULL,&processed);rc|=vf_receive(&frameif,&routes,&ipc,NULL);vf_stop(&frameif);
    size_t n;rc|=vn_attach(&native,NULL,0,0,mac);rc|=vn_identify(&native);rc|=vn_start(&native);rc|=vn_pull(&native,packet,sizeof packet,&n);rc|=vn_inject(&native,packet,sizeof packet);rc|=vn_flush_signal(&native);vn_stop(&native);rc|=vn_can_unload(&native);rc|=vn_route_read(rtmsg,sizeof rtmsg,1,1,&routes.pending[0]);
    rc|=edge_start(&edge,NULL,&routes,&ipc,1,1,mac,peer);rc|=edge_drain(&edge,&routes,&ipc,&processed);rc|=edge_receive(&edge,&routes,&ipc);edge_stop(&edge,&ipc);return rc;
}
