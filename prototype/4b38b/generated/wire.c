/* Host-only exact-length byte framing. Message type constants are LE. */
#include "multip_peer.h"
static size_t fixed_len(uint32_t t) {
    if (t == TN_PKT_INITIATION) return sizeof(struct tn_pkt_initiation);
    if (t == TN_PKT_RESPONSE) return sizeof(struct tn_pkt_response);
    if (t == TN_PKT_COOKIE) return sizeof(struct tn_pkt_cookie);
    return 0;
}
_Static_assert(offsetof(struct mp_data, body) == 16, "wire header");
int mp_wire_encode(uint32_t t, const void *msg, uint8_t *out, size_t cap, size_t *len) {
    *len = 0;
    uint32_t actual; memcpy(&actual,msg,4);
    if (t != actual) return EINVAL;
    size_t n = fixed_len(t);
    if (t == TN_PKT_DATA) {
        const struct mp_data *d = msg;
        if (d->len > MP_PAD) return EINVAL;
        n = 16+d->len+NOISE_AUTHTAG_LEN;
    }
    if (!n) return EINVAL;
    if (cap < n) return ENOSPC;
    memcpy(out,msg,n); *len = n; return 0;
}
int mp_wire_decode(const uint8_t *buf, size_t len, uint32_t *t, void *out, size_t cap) {
    *t = 0;
    if (len < 4 || len > MP_WIRE_MAX) return EINVAL;
    uint32_t type; memcpy(&type,buf,4);
    size_t n = fixed_len(type);
    if (type == TN_PKT_DATA) {
        if (len < 32 || len-32 > MP_PAD) return EINVAL;
        if (cap < sizeof(struct mp_data)) return ENOSPC;
        struct mp_data *d = out; memset(d,0,sizeof *d);
        memcpy(d,buf,len); d->len = len-32;
    } else {
        if (!n || len != n) return EINVAL;
        if (cap < n) return ENOSPC;
        memcpy(out,buf,n);
    }
    *t = type; return 0;
}
