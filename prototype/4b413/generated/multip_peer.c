/* Host-only, serialized proof of the multi-peer Noise boundary. Based on the
 * OpenBSD APIs and wire structs in Turbo VPN. Timers, transport,
 * and Tailscale ACL mapping are intentionally not implemented. IPv4 subset,
 * exact port rules and bounded queues are host-only experiments.
 * Never install or expose this test harness to a network. */
#include "multip_peer.h"

static struct noise_remote *remote_get(void *arg, uint8_t pub[32]) {
    struct mp_node *n = arg;
    if (n->expected_initiator && memcmp(n->expected_initiator,pub,32)) return NULL;
    for (unsigned i = 0; i < MP_PEERS; ++i)
        if (n->peers[i].used && !memcmp(n->peers[i].remote.r_public, pub, 32))
            return &n->peers[i].remote;
    return NULL;
}
struct mp_peer *mp_by_ip(struct mp_node *n, uint32_t ip) {
    for (unsigned i = 0; i < MP_PEERS; ++i)
        if (n->peers[i].used && n->peers[i].ip == ip) return &n->peers[i];
    return NULL;
}
struct mp_peer *mp_by_index(struct mp_node *n, uint32_t value) {
    if (!value) return NULL;
    for (unsigned i = 0; i < MP_INDICES; ++i)
        if (n->indices[i].value == value) return n->indices[i].owner;
    return NULL;
}
static uint32_t index_set(void *arg, struct noise_remote *r) {
    struct mp_node *n = arg;
    struct mp_peer *p = NULL;
    uint32_t v;
    for (unsigned i = 0; i < MP_PEERS; ++i)
        if (n->peers[i].used && &n->peers[i].remote == r) p = &n->peers[i];
    /* The vendored Noise callback cannot return errno. Zero is a sentinel;
     * wrappers check it before emitting or completing any handshake and clear
     * only the affected peer. Serialized host API; no concurrent access. */
    if (!p || mp_index_count(n) >= n->index_limit) return 0;
    for (unsigned i = 0; i < MP_INDICES; ++i) {
        if (n->indices[i].value) continue;
        for (unsigned attempt = 0; attempt < 64; ++attempt) {
            v = arc4random();
            if (!v || mp_by_index(n, v)) continue;
            n->indices[i] = (struct mp_index){v, p};
            return v;
        }
        return 0;
    }
    return 0;
}
static void index_drop(void *arg, uint32_t value) {
    struct mp_node *n = arg;
    if (!value) return;
    for (unsigned i = 0; i < MP_INDICES; ++i)
        if (n->indices[i].value == value) {
            n->indices[i] = (struct mp_index){0};
            return;
        }
}
unsigned mp_index_count(const struct mp_node *n) {
    unsigned count = 0;
    for (unsigned i = 0; i < MP_INDICES; ++i) count += n->indices[i].value != 0;
    return count;
}
int mp_init_key(struct mp_node *n, uint32_t ip, const uint8_t private_key[32]) {
    struct noise_upcall up = { .u_arg = n, .u_remote_get = remote_get,
        .u_index_set = index_set, .u_index_drop = index_drop };
    uint8_t secret[32];
    memset(n, 0, sizeof *n);
    n->ip = ip;
    n->index_limit = MP_INDICES;
    noise_local_init(&n->local, &up);
    if (private_key) memcpy(secret, private_key, sizeof secret);
    else arc4random_buf(secret, sizeof secret);
    noise_local_lock_identity(&n->local);
    int rc = noise_local_set_private(&n->local, secret);
    noise_local_unlock_identity(&n->local);
    explicit_bzero(secret, sizeof secret);
    if (rc) return rc;
    rc = noise_local_keys(&n->local, n->pub, NULL);
    if (rc) return rc;
    pool_init(&n->cookie_pool, sizeof(struct ratelimit_entry), 0, IPL_NET, 0, "mp-cookie", NULL);
    rc = cookie_checker_init(&n->checker, &n->cookie_pool);
    if (rc) { pool_destroy(&n->cookie_pool); return rc; }
    n->checker_ready = 1;
    cookie_checker_update(&n->checker, n->pub);
    return 0;
}
int mp_init(struct mp_node *n,uint32_t ip){return mp_init_key(n,ip,NULL);}
int mp_add(struct mp_node *n, uint32_t ip, const uint8_t pub[32]) {
    if (!ip || ip == n->ip || mp_by_ip(n, ip) || !memcmp(pub, n->pub, 32)) return EINVAL;
    for (unsigned i = 0; i < MP_PEERS; ++i)
        if (n->peers[i].used && !memcmp(n->peers[i].remote.r_public, pub, 32)) return EINVAL;
    for (unsigned i = 0; i < MP_PEERS; ++i) {
        struct mp_peer *p = &n->peers[i];
        if (p->used) continue;
        p->ip = ip;
        p->used = 1;
        noise_remote_init(&p->remote, (uint8_t *)pub, &n->local);
        cookie_maker_init(&p->maker, (uint8_t *)pub);
        return 0;
    }
    return ENOSPC;
}
int mp_remove(struct mp_node *n, uint32_t ip) {
    struct mp_peer *p = mp_by_ip(n, ip);
    if (!p) return ENOENT;
    noise_remote_clear(&p->remote);
    /* Defensive removal of any residual mappings before slot reuse. */
    for (unsigned i = 0; i < MP_INDICES; ++i)
        if (n->indices[i].owner == p) n->indices[i] = (struct mp_index){0};
    explicit_bzero(p, sizeof *p);
    /* Conservative revocation: discard ALL pending plaintext on changes. */
    explicit_bzero(&n->rx, sizeof n->rx);
    explicit_bzero(&n->tx, sizeof n->tx);
    return 0;
}
int mp_initiate(struct mp_node *n, uint32_t dst, struct tn_pkt_initiation *m) {
    memset(m, 0, sizeof *m);
    struct mp_peer *p = mp_by_ip(n, dst);
    if (!p) return ENOENT;
    m->t = TN_PKT_INITIATION;
    int rc = noise_create_initiation(&p->remote, &m->s_idx, m->ue, m->es, m->ets);
    if (!rc && (!m->s_idx || mp_by_index(n, m->s_idx) != p)) {
        noise_remote_clear(&p->remote);
        rc = ENOSPC;
    }
    if (rc) explicit_bzero(m, sizeof *m);
    else cookie_maker_mac(&p->maker, &m->m, m, sizeof *m-sizeof m->m);
    return rc;
}
static int check_mac(struct mp_node *n, struct cookie_macs *m, void *buf, size_t len, uint32_t idx, int busy, struct sockaddr_in *from, struct tn_pkt_cookie *c) {
    if (c) memset(c, 0, sizeof *c);
    if (busy && (!from || from->sin_family != AF_INET)) return EINVAL;
    int rc = cookie_checker_validate_macs(&n->checker, m, buf, len, busy, sintosa(from));
    if (rc == EAGAIN && c) {
        c->t = TN_PKT_COOKIE; c->r_idx = idx;
        cookie_checker_create_payload(&n->checker, m, c->nonce, c->ec, sintosa(from));
    }
    return rc;
}
int mp_respond_from(struct mp_node *n, struct tn_pkt_initiation *m, struct tn_pkt_response *r, int busy, struct sockaddr_in *from, struct tn_pkt_cookie *c) {
    struct noise_remote *p = NULL;
    memset(r, 0, sizeof *r);
    if (m->t != TN_PKT_INITIATION || !m->s_idx) return EINVAL;
    int rc = check_mac(n, &m->m, m, sizeof *m-sizeof m->m, m->s_idx, busy, from, c);
    if (rc) return rc;
    rc = noise_consume_initiation(&n->local, &p, m->s_idx, m->ue, m->es, m->ets);
    if (rc) return rc;
    struct mp_peer *owner = mp_by_index(n, p->r_handshake.hs_local_index);
    if (!owner || &owner->remote != p) {
        noise_remote_clear(p);
        return ENOSPC;
    }
    r->t = TN_PKT_RESPONSE;
    rc = noise_create_response(p, &r->s_idx, &r->r_idx, r->ue, r->en);
    if (!rc) rc = noise_remote_begin_session(p);
    if (rc) explicit_bzero(r, sizeof *r);
    else cookie_maker_mac(&owner->maker, &r->m, r, sizeof *r-sizeof r->m);
    return rc;
}
int mp_respond(struct mp_node *n, struct tn_pkt_initiation *m, struct tn_pkt_response *r) { return mp_respond_from(n,m,r,0,NULL,NULL); }
int mp_finish_from(struct mp_node *n, struct tn_pkt_response *r, int busy, struct sockaddr_in *from, struct tn_pkt_cookie *c) {
    if (r->t != TN_PKT_RESPONSE || !r->s_idx || !r->r_idx) return EINVAL;
    struct mp_peer *p = mp_by_index(n, r->r_idx);
    if (!p) return ENOENT;
    int rc = check_mac(n, &r->m, r, sizeof *r-sizeof r->m, r->s_idx, busy, from, c);
    if (rc) return rc;
    rc = noise_consume_response(&p->remote, r->s_idx, r->r_idx, r->ue, r->en);
    return rc ? rc : noise_remote_begin_session(&p->remote);
}
int mp_finish(struct mp_node *n, struct tn_pkt_response *r) { return mp_finish_from(n,r,0,NULL,NULL); }
int mp_cookie(struct mp_node *n, struct tn_pkt_cookie *c) {
    if (c->t != TN_PKT_COOKIE || !c->r_idx) return EINVAL;
    struct mp_peer *p = mp_by_index(n, c->r_idx);
    if (!p) return ENOENT;
    return cookie_maker_consume_payload(&p->maker, c->nonce, c->ec);
}
static uint32_t ip_at(const uint8_t *p) {
    return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
}
static unsigned be16(const uint8_t *p) { return (unsigned)p[0]<<8 | p[1]; }
/* Strict subset: IPv4, no IP options or fragmentation; TCP/UDP only.
 * L4 checksum and TCP state are the native stack's responsibility later. */
static int packet_valid(const uint8_t *p, size_t len) {
    if (len < 20 || len > MP_MTU || p[0] != 0x45 || be16(p+2) != len || !p[8]) return 0;
    if (be16(p+6) & 0xbfff) return 0; /* only DF may be set */
    unsigned sum = 0;
    for (unsigned i = 0; i < 20; i += 2) sum += be16(p+i);
    while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
    if (sum != 65535) return 0;
    if (p[9] == 17) return len >= 28 && be16(p+24) == len-20 && be16(p+20) && be16(p+22);
    if (p[9] == 6) return len >= 40 && (p[32]>>4)*4u >= 20 && (p[32]>>4)*4u <= len-20 && be16(p+20) && be16(p+22);
    return 0;
}
static uint64_t reply_now(void){struct timespec ts;getnanouptime(&ts);return (uint64_t)ts.tv_sec*1000000000ULL+(uint64_t)ts.tv_nsec;}
static int permit(const struct mp_peer *p, unsigned dir, const uint8_t *packet) {
    for (unsigned i = 0; i < p->rule_count; ++i) {
        const struct mp_rule *r = &p->rules[i];
        if (r->direction == dir && r->protocol == packet[9] && mp_rule_match(r,be16(packet+22))) return 1;
    }
    if(dir==MP_OUT&&packet[9]==6)return tr_out(p->tcp,be16(packet+20),be16(packet+22),packet[33],reply_now());
    if(dir==MP_OUT&&packet[9]==17)return ur_allow(p->replies,be16(packet+20),be16(packet+22),reply_now());
    return 0;
}
int mp_policy(struct mp_node *n, uint32_t ip, const struct mp_rule *rules, unsigned count) {
    struct mp_peer *p = mp_by_ip(n, ip);
    if (!p) return ENOENT;
    if (count > MP_RULES || (count && !rules)) return EINVAL;
    for (unsigned i = 0; i < count; ++i)
        if ((rules[i].direction != MP_IN && rules[i].direction != MP_OUT) ||
            (rules[i].protocol != 6 && rules[i].protocol != 17) || !mp_rule_valid(&rules[i])) return EINVAL;
    struct mp_rule next[MP_RULES] = {0};
    if (count) memcpy(next, rules, count*sizeof *rules);
    memcpy(p->rules, next, sizeof next); p->rule_count = count;
    explicit_bzero(p->replies,sizeof p->replies);
    explicit_bzero(p->tcp,sizeof p->tcp);
    explicit_bzero(p->outbound_udp,sizeof p->outbound_udp);
    explicit_bzero(p->outbound_tcp,sizeof p->outbound_tcp);
    explicit_bzero(&n->rx, sizeof n->rx);
    explicit_bzero(&n->tx, sizeof n->tx);
    return 0;
}
static int check_out(struct mp_node *n, const uint8_t *packet, size_t len, struct mp_peer **peer) {
    if (!packet_valid(packet, len) || ip_at(packet+12) != n->ip) return EINVAL;
    *peer = mp_by_ip(n, ip_at(packet+16));
    if (!*peer) return ENOENT;
    if(!n->originate)return permit(*peer, MP_OUT, packet)?0:EACCES;
    uint64_t now=reply_now();struct mp_peer *p=*peer;
    unsigned l=be16(packet+20),r=be16(packet+22);
    if(packet[9]==6)return of_can_send(p->outbound_tcp,l,r,packet[33],now)?0:EACCES;
    if(ur_allow(p->replies,l,r,now)||ur_allow(p->outbound_udp,l,r,now))return 0;
    for(unsigned i=0;i<UR_COUNT;i++)if(!ur_live(p->outbound_udp+i,now))return 0;
    return EACCES;
}
int mp_validate_out(struct mp_node *n,const uint8_t *packet,size_t len){struct mp_peer *p;return check_out(n,packet,len,&p);}
int mp_seal_packet(struct mp_node *n, const uint8_t *packet, size_t len, struct mp_data *d) {
    memset(d, 0, sizeof *d);
    struct mp_peer *p;
    int rc = check_out(n, packet, len, &p);
    if (rc) return rc;
    uint64_t nonce = 0;
    d->type = TN_PKT_DATA;
    d->len = (len+15u)&~(size_t)15u;
    memcpy(d->body, packet, len);
    rc = noise_remote_encrypt(&p->remote, &d->index, &nonce, d->body, d->len);
    if (rc && rc != ESTALE) { explicit_bzero(d, sizeof *d); return rc; }
    htolem64(d->nonce, nonce);
    if(n->originate){
        uint64_t now=reply_now();unsigned l=be16(packet+20),r=be16(packet+22);
        if(packet[9]==6)of_sent(p->outbound_tcp,l,r,packet[33],now);
        else if(!ur_allow(p->replies,l,r,now)&&!ur_add(p->outbound_udp,l,r,now)){
            explicit_bzero(d,sizeof *d);return EACCES;
        }
    }
    return 0;
}
int mp_keepalive(struct mp_node *n, uint32_t dst, struct mp_data *d) {
    memset(d,0,sizeof *d);
    struct mp_peer *p = mp_by_ip(n,dst);
    if (!p) return ENOENT;
    uint64_t nonce = 0; d->type = TN_PKT_DATA;
    int rc = noise_remote_encrypt(&p->remote,&d->index,&nonce,d->body,0);
    if (rc && rc != ESTALE) { explicit_bzero(d,sizeof *d); return rc; }
    htolem64(d->nonce,nonce); return 0;
}
int mp_open_packet(struct mp_node *n, const struct mp_data *d, uint8_t *packet, size_t cap, size_t *len) {
    *len = 0;
    if (d->type != TN_PKT_DATA || d->len > MP_PAD || (d->len && d->len < 28)) return EINVAL;
    struct mp_peer *p = mp_by_index(n, d->index);
    if (!p) return ENOENT;
    uint8_t tmp[sizeof d->body];
    memcpy(tmp, d->body, d->len+NOISE_AUTHTAG_LEN);
    int rc = noise_remote_decrypt(&p->remote, d->index, lemtoh64(d->nonce), tmp, d->len+NOISE_AUTHTAG_LEN);
    if (rc == ECONNRESET || rc == ESTALE) rc = 0; /* authenticated session confirmation/rekey hint */
    if (!rc && d->len) {
        size_t iplen = be16(tmp+2);
        if (iplen > d->len || (d->len != iplen && ((iplen+15u)&~(size_t)15u) != d->len) || !packet_valid(tmp, iplen)) rc = EINVAL;
        else {
            for (size_t i = iplen; i < d->len; ++i) if (tmp[i]) rc = EINVAL;
            if (!rc && (ip_at(tmp+12) != p->ip || ip_at(tmp+16) != n->ip)) rc = EACCES;
            uint64_t now=reply_now();struct of_tcp *tcp_reply=NULL;int udp_reply=0;
            if(!rc&&n->originate){
                if(tmp[9]==6)tcp_reply=of_reply(p->outbound_tcp,be16(tmp+22),be16(tmp+20),tmp[33],now);
                else udp_reply=ur_allow(p->outbound_udp,be16(tmp+22),be16(tmp+20),now);
            }
            if(!rc&&!tcp_reply&&!udp_reply&&!permit(p,MP_IN,tmp))rc=EACCES;
            if (!rc && iplen > cap) rc = ENOSPC;
            /* Grant only after cryptographic authentication, exact peer IP,
             * explicit inbound policy and output capacity all pass. */
            if (!rc && !tcp_reply && tmp[9]==6 && !tr_in(p->tcp,be16(tmp+22),be16(tmp+20),tmp[33],reply_now())) rc=ENOSPC;
            if (!rc && !udp_reply && tmp[9]==17 && !ur_add(p->replies,be16(tmp+22),be16(tmp+20),reply_now())) rc=ENOSPC;
            if (!rc) { if(tcp_reply)of_received(tcp_reply,tmp[33],now); memcpy(packet, tmp, iplen); *len = iplen; }
        }
    }
    explicit_bzero(tmp, sizeof tmp);
    return rc;
}
int mp_seal(struct mp_node *n, const uint8_t packet[MP_LEN], struct mp_data *d) { return mp_seal_packet(n, packet, MP_LEN, d); }
int mp_open(struct mp_node *n, const struct mp_data *d, uint8_t packet[MP_LEN]) {
    size_t len; memset(packet, 0, MP_LEN);
    int rc = mp_open_packet(n, d, packet, MP_LEN, &len);
    if (!rc && len != MP_LEN) { explicit_bzero(packet, MP_LEN); return EINVAL; }
    return rc;
}
static int push(struct mp_queue *q, const uint8_t *p, size_t len) {
    if (q->count >= MP_QUEUE) return ENOSPC;
    struct mp_slot *s = &q->slots[(q->head+q->count)%MP_QUEUE];
    memcpy(s->packet, p, len); s->len = len; ++q->count; return 0;
}
static void pop(struct mp_queue *q) {
    explicit_bzero(&q->slots[q->head], sizeof q->slots[0]);
    q->head = (q->head+1)%MP_QUEUE; --q->count;
}
int mp_queue_tx(struct mp_node *n, const uint8_t *p, size_t len) {
    struct mp_peer *peer; int rc = check_out(n, p, len, &peer);
    return rc ? rc : push(&n->tx, p, len);
}
int mp_drain_tx(struct mp_node *n, struct mp_data *d) {
    memset(d, 0, sizeof *d);
    if (!n->tx.count) return ENOENT;
    struct mp_slot *s = &n->tx.slots[n->tx.head];
    int rc = mp_seal_packet(n, s->packet, s->len, d); pop(&n->tx); return rc;
}
int mp_queue_rx(struct mp_node *n, const struct mp_data *d) {
    if (n->rx.count >= MP_QUEUE) return ENOSPC;
    uint8_t p[MP_MTU]; size_t len;
    int rc = mp_open_packet(n, d, p, sizeof p, &len);
    if (!rc && len) rc = push(&n->rx, p, len);
    explicit_bzero(p, sizeof p); return rc;
}
int mp_drain_rx(struct mp_node *n, uint8_t *p, size_t cap, size_t *len) {
    *len = 0;
    if (!n->rx.count) return ENOENT;
    struct mp_slot *s = &n->rx.slots[n->rx.head];
    if (s->len > cap) return ENOSPC;
    memcpy(p, s->packet, s->len); *len = s->len; pop(&n->rx); return 0;
}
void mp_fini(struct mp_node *n) {
    for (unsigned i = 0; i < MP_PEERS; ++i)
        if (n->peers[i].used) (void)mp_remove(n, n->peers[i].ip);
    if (n->checker_ready) { cookie_checker_deinit(&n->checker); pool_destroy(&n->cookie_pool); }
    explicit_bzero(n, sizeof *n);
}
