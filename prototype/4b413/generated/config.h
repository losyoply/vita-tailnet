/* Trusted, serialized in-process experiment, not a kernel IPC ABI. */
#ifndef VT_CONFIG_H
#define VT_CONFIG_H
#include "manager.h"
struct cfg_peer {uint32_t ip;uint8_t key[32];uint32_t count;struct mp_rule rules[MP_RULES];};
struct cfg_snapshot {uint64_t generation;uint32_t ip,count;struct cfg_peer peers[MP_PEERS];};
int cfg_init(uint32_t ip,const uint8_t secret[32],uint8_t pub[32]);
int cfg_apply(const struct cfg_snapshot *);
int cfg_revoke(uint64_t generation);
int cfg_enable(int enabled);
int cfg_originate(void);
int cfg_allowed(uint32_t peer,uint8_t direction,uint8_t protocol,uint16_t port);
int cfg_peer_count(void);
int cfg_ready(void);
uint32_t cfg_local_ip(void);
int cfg_has_peer(uint32_t ip);
uint32_t cfg_peer_ip(const uint8_t key[32]);
int cfg_handshake_probe(uint32_t peer);
void cfg_close(void);
/* Fixed-width host FFI; not a serialized or kernel syscall ABI. */
struct cfg_event {uint64_t epoch;uint32_t kind,ip,len;uint8_t key[32],bytes[MP_WIRE_MAX];};
uint64_t cfg_epoch(void);
int cfg_sleep(int sleeping);
int cfg_poll_wire(uint32_t ip,uint64_t epoch,struct cfg_event *out);
int cfg_send_ip(const uint8_t *p,size_t len,uint64_t epoch,struct cfg_event *out);
int cfg_receive_wire(const uint8_t key[32],const uint8_t *p,size_t len,uint64_t epoch,struct cfg_event *out);
#endif
