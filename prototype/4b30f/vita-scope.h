#ifndef VT41_VITA_KERNEL_SCOPE_H
#define VT41_VITA_KERNEL_SCOPE_H
#include "kernel-scope.h"
typedef struct {KScope scope;uint32_t seq;int open_rc,send_rc,recv_rc,close_rc;} VKS;
int vks_capture(VKS *,uint64_t);
int vks_preflight(VKS *);
int vks_live(VKS *,uint64_t,unsigned *);
int vks_restored(VKS *);
#endif
