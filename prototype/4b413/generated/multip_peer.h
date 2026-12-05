/* Host-only experiment; NOT a deployable WireGuard implementation. */
#ifndef MP_H
#define MP_H
#include <tn_core.h>

#include "udp_reply.h"
#include "tcp_reply.h"
#include "outbound.h"
#define MP_PEERS 5
#define MP_INDICES (8 * MP_PEERS)
#define MP_LEN 32 /* fixed-length IPv4 UDP sample, already padded */
#define MP_MTU 1420
#define MP_PAD 1424
#define MP_RULES 32
#define MP_QUEUE 4
#define MP_IN 1
#define MP_OUT 2

/* last=0 means exact port for existing callers. */
struct mp_rule { uint8_t direction, protocol; uint16_t port,last; };
static inline int mp_rule_match(const struct mp_rule *r,unsigned port){return port>=r->port&&port<=(r->last?r->last:r->port);}
static inline int mp_rule_valid(const struct mp_rule *r){return r->port&&(!r->last||r->last>=r->port);}
struct mp_slot { size_t len; uint8_t packet[MP_MTU]; };
struct mp_queue { unsigned head, count; struct mp_slot slots[MP_QUEUE]; };

struct mp_peer {
    struct noise_remote remote;
    struct cookie_maker maker;
    uint32_t ip;
    int used;
    unsigned rule_count;
    struct mp_rule rules[MP_RULES];
    struct ur_entry replies[UR_COUNT];
    struct tr_entry tcp[TR_COUNT];
    struct ur_entry outbound_udp[UR_COUNT];
    struct of_tcp outbound_tcp[OF_TCP_COUNT];
};
struct mp_index {
    uint32_t value;
    struct mp_peer *owner;
};
struct mp_node {
    struct noise_local local;
    struct cookie_checker checker;
    struct pool cookie_pool;
    int checker_ready;
    uint8_t pub[32];
    uint32_t ip;
    unsigned originate;
    struct mp_peer peers[MP_PEERS];
    struct mp_index indices[MP_INDICES];
    unsigned index_limit; /* test-controlled allocation ceiling; default MP_INDICES */
    struct mp_queue rx, tx;
    const uint8_t *expected_initiator; /* transient trusted wrapper constraint */
};
struct mp_data {
    uint32_t type, index;
    uint8_t nonce[8];
    uint8_t body[MP_PAD + NOISE_AUTHTAG_LEN];
    size_t len; /* padded plaintext length; host metadata, not on wire */
};
int mp_init(struct mp_node *, uint32_t ip);
int mp_init_key(struct mp_node *, uint32_t ip, const uint8_t private_key[32]);
int mp_add(struct mp_node *, uint32_t ip, const uint8_t pub[32]);
int mp_remove(struct mp_node *, uint32_t ip);
unsigned mp_index_count(const struct mp_node *);
int mp_policy(struct mp_node *, uint32_t, const struct mp_rule *, unsigned);
int mp_seal_packet(struct mp_node *, const uint8_t *, size_t, struct mp_data *);
int mp_validate_out(struct mp_node *,const uint8_t *,size_t);
int mp_open_packet(struct mp_node *, const struct mp_data *, uint8_t *, size_t, size_t *);
int mp_keepalive(struct mp_node *, uint32_t, struct mp_data *);
int mp_queue_tx(struct mp_node *, const uint8_t *, size_t);
int mp_drain_tx(struct mp_node *, struct mp_data *);
int mp_queue_rx(struct mp_node *, const struct mp_data *);
int mp_drain_rx(struct mp_node *, uint8_t *, size_t, size_t *);
struct mp_peer *mp_by_ip(struct mp_node *, uint32_t ip);
struct mp_peer *mp_by_index(struct mp_node *, uint32_t index);
int mp_initiate(struct mp_node *, uint32_t dst, struct tn_pkt_initiation *);
int mp_respond(struct mp_node *, struct tn_pkt_initiation *, struct tn_pkt_response *);
int mp_finish(struct mp_node *, struct tn_pkt_response *);
int mp_respond_from(struct mp_node *, struct tn_pkt_initiation *, struct tn_pkt_response *, int, struct sockaddr_in *, struct tn_pkt_cookie *);
int mp_finish_from(struct mp_node *, struct tn_pkt_response *, int, struct sockaddr_in *, struct tn_pkt_cookie *);
int mp_cookie(struct mp_node *, struct tn_pkt_cookie *);
#define MP_WIRE_MAX (16+MP_PAD+NOISE_AUTHTAG_LEN)
int mp_wire_encode(uint32_t type, const void *msg, uint8_t *out, size_t cap, size_t *len);
int mp_wire_decode(const uint8_t *buf, size_t len, uint32_t *type, void *out, size_t cap);
int mp_seal(struct mp_node *, const uint8_t packet[MP_LEN], struct mp_data *);
int mp_open(struct mp_node *, const struct mp_data *, uint8_t packet[MP_LEN]);
void mp_fini(struct mp_node *);
#endif
