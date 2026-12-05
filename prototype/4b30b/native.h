#ifndef VT41_NATIVE_H
#define VT41_NATIVE_H
#include <stddef.h>
#include <stdint.h>
/* Trusted worker-only API; no user syscall exposes these operations.
 * One-shot resident descriptor. Caller retains exclusive report fd and
 * proves absence of other0 before attach, config/link state before enable.
 * scope must prove CURRENT route/alias ownership, not a user flag. */
typedef int (*VNScope)(void *,uint64_t);
int vn_prepare(int fd);
int vn_config(void);
int vn_link(void);
int vn_start(uint64_t owner,VNScope scope,void *ctx);
int vn_step(void);
int vn_stop(void);
int vn_quiesced(void);
#endif
