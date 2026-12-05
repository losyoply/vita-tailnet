/* Based on upstream Vita Turbo VPN descriptor indices. No attach/export
 * resolution or native pointer dereferences: firmware proof still required. */
#include "frame-if.h"
#ifdef TN_SHIM_VITA
_Static_assert(sizeof(void*)==4,"Vita descriptor pointers");
/* desc is first field. Native callbacks only update atomic flags. */
static int init(void *d,int arg){(void)arg;struct vf_driver *v=d;__atomic_fetch_or(&v->flags,VF_LINK|VF_CHANGED,__ATOMIC_RELEASE);return 0;}
static int stop(void *d,int arg){(void)arg;struct vf_driver *v=d;__atomic_fetch_and(&v->flags,~VF_LINK,__ATOMIC_RELEASE);__atomic_fetch_or(&v->flags,VF_CHANGED,__ATOMIC_RELEASE);return 0;}
static int kick(void *d,int arg){(void)arg;struct vf_driver *v=d;__atomic_fetch_or(&v->flags,VF_KICK,__ATOMIC_RELEASE);return 0;}
static int mcast(void *d,const void *p,int len){(void)d;(void)p;(void)len;return 0;}
static int ioctl(void *d,uint32_t cmd,void *p,int len){(void)d;(void)cmd;(void)p;(void)len;return EINVAL;}
#endif
int vf_driver_prepare(struct vf_driver *d,int firmware,int layout,const uint8_t mac[6]){
    memset(d,0,sizeof *d);if(!firmware||!layout||!mac||(mac[0]&3)!=2)return EACCES;
#ifdef TN_SHIM_VITA
    d->desc[0x10]=(uintptr_t)init;d->desc[0x11]=(uintptr_t)stop;d->desc[0x12]=(uintptr_t)kick;d->desc[0x13]=(uintptr_t)mcast;d->desc[0x14]=(uintptr_t)ioctl;
#endif
    d->desc[0x16]=5;memcpy(&d->desc[0x17],mac,6);d->desc[0x19]=1500;return 0;
}
unsigned vf_driver_flags(struct vf_driver *d){return __atomic_fetch_and(&d->flags,VF_LINK,__ATOMIC_ACQ_REL);}
