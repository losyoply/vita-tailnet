#ifndef VT_DYNAMIC_CONTROL_H
#define VT_DYNAMIC_CONTROL_H
#include <stdint.h>
#include <stddef.h>
/* Public-only request, fixed byte layout: magic, nonce, generation (LE),
 * four IPv4 addresses (BE), public keys, UDP service port (BE), reserved. */
enum {DC_WAIT=0,DC_ATTACHED=1,DC_LINKED=2,DC_ACTIVE=3,DC_QUIET=4,DC_RESTORED=5,DC_FAILED=6,DC_FROZEN=7};
enum {DC_LINK=1,DC_ARM=2,DC_STOP=3,DC_RESTORE=4,DC_DRAIN=5,DC_DRAIN_ACK=6};
int vtDynamicStart(const void *,uint32_t);
int vtDynamicService(void *,uint32_t);
int vtDynamicAdvance(unsigned);
int vtDynamicHeartbeat(uint32_t);
int vtDynamicPhase(void);
int vtDynamicResult(void);
#endif
