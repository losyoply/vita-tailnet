#ifndef VT_RECONNECT_DRAIN_POLICY_H
#define VT_RECONNECT_DRAIN_POLICY_H
#include <stdint.h>
/* While independently parked, wait for existing I/O workers to disappear
 * without opening a socket. An active/uncertain data plane retains the
 * original bounded 15s retirement policy. */
static inline int sl_drain_wait(int parked,uint64_t elapsed){return elapsed!=UINT64_MAX&&(parked||elapsed<15000000ull);}
#endif
