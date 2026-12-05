#ifndef VT_NATIVE_OWNER_H
#define VT_NATIVE_OWNER_H
#include "config.h"

/* Trusted serialized core boundary, NOT a syscall or shared-memory ABI.
 * The caller must already own the local identity exclusively; this module
 * enforces one C-engine owner in this address space, not cross-process locks.
 * The secret source must be a trusted local routine, never a user callback. */
typedef struct {uint64_t owner;uint8_t self_public[32];struct cfg_snapshot snapshot;} NO_Plan;
typedef struct {unsigned state;uint64_t owner,generation;uint32_t own,count,peers[MP_PEERS];} NO;
enum {NO_NEW,NO_PREPARED,NO_ENABLED,NO_DEAD};
typedef int (*NO_KeySource)(void *,uint8_t[32]);
int no_prepare(NO *,const NO_Plan *,NO_KeySource,void *);
/* Caller has independently verified its route transaction and current map. */
int no_enable(NO *,uint64_t owner,uint64_t generation);
int no_check(NO *,uint64_t owner,uint64_t generation);
int no_stop(NO *);
#endif
