/* Serialized host lifecycle experiment. All I/O through this wrapper. */
#ifndef MP_MANAGER_H
#define MP_MANAGER_H
#include "multip_peer.h"
enum mc_kind { MC_NONE, MC_WIRE, MC_IP };
struct mc_event { enum mc_kind kind; uint32_t peer; uint64_t epoch; size_t len; uint8_t bytes[MP_WIRE_MAX]; };
struct mc_peer {
    uint64_t birth, last_activity, retry_at, passive_at, unanswered_at, last_tx;
    uint32_t confirm_index;
    unsigned attempts, persistent;
    int established, initiator, pending, want, passive, unanswered, activity;
};
struct mc {
    struct mp_node node;
    struct mc_peer state[MP_PEERS];
    uint64_t now, epoch;
    int enabled, sleeping;
};
int mc_init(struct mc *, uint32_t ip);
int mc_add(struct mc *, uint32_t ip, const uint8_t pub[32], unsigned persistent);
int mc_remove(struct mc *, uint32_t ip);
int mc_enable(struct mc *, int enabled, uint64_t now);
int mc_sleep(struct mc *, int sleeping, uint64_t now);
int mc_poll(struct mc *, uint32_t ip, uint64_t now, struct mc_event *);
int mc_send(struct mc *, const uint8_t *, size_t, uint64_t now, struct mc_event *);
int mc_receive(struct mc *, const uint8_t *, size_t, uint64_t now, struct mc_event *);
int mc_event_current(const struct mc *, const struct mc_event *);
void mc_fini(struct mc *);
#endif
