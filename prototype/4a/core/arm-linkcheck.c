/* Link-only experiment, not an installable or runnable kernel module. */
#include "config.h"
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
    rc|=cfg_sleep(1);rc|=cfg_revoke(2);cfg_close();return rc;
}
