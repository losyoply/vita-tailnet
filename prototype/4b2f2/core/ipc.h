/* Versioned little-endian ARM/host ABI, no pointers or native size_t fields.
 * This is a wire-only IPC candidate, not an exported PSV syscall yet. */
#ifndef VT_IPC_H
#define VT_IPC_H
#include "config.h"
#define VT_ABI 1u
#define VT_CAP 8u
#define VT_STATUS 1u
#define VT_PUSH 2u
#define VT_TAKE 3u
struct vt_msg {
    uint32_t abi,op,len,reserved;
    uint64_t session,reserved64;
    uint8_t key[32],bytes[MP_WIRE_MAX];
};
_Static_assert(sizeof(struct vt_msg)==1520,"IPC ABI size");
_Static_assert(offsetof(struct vt_msg,session)==16,"IPC ABI session");
_Static_assert(offsetof(struct vt_msg,bytes)==64,"IPC ABI data");
struct vt_queue {unsigned head,count;struct vt_msg slot[VT_CAP];};
struct vt_ipc {uint64_t session,core_epoch;int32_t owner;int online;struct vt_queue rx,tx;struct vt_msg scratch;};
struct vt_copy {int (*in)(void *,const void *,size_t);int (*out)(void *,const void *,size_t);};
/* ALL calls serialized by the owner, including kernel-side queue operations.
 * pid and shell_verified originate from OS, never from the message. */
int vt_bind(struct vt_ipc *,int32_t pid,int shell_verified);
int vt_online(struct vt_ipc *,int on);
void vt_release(struct vt_ipc *);
int vt_call(struct vt_ipc *,int32_t pid,int shell_verified,void *user,size_t size,const struct vt_copy *);
int vt_kernel_tx(struct vt_ipc *,const struct cfg_event *);
int vt_kernel_rx(struct vt_ipc *,struct vt_msg *);
#endif
