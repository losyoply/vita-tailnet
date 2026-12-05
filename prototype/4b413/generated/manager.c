#include "manager.h"
#define SEC 1000ULL
#define RETRY (REKEY_TIMEOUT*SEC)
#define BACKOFF (60*SEC)
#define ACTIVE (30*SEC)
static uint64_t retry_jitter(void){return arc4random_uniform(REKEY_TIMEOUT_JITTER);}
static int time_ok(struct mc *m,uint64_t now) {
    if (now < m->now || now > UINT64_MAX-1000000) return EINVAL;
    m->now=now; return 0;
}
static int online(const struct mc *m){return m->enabled && !m->sleeping;}
static struct mc_peer *state(struct mc *m,struct mp_peer *p){return &m->state[p-m->node.peers];}
static void clear_peer(struct mc *m,struct mp_peer *p,int want){
    struct mc_peer *s=state(m,p);unsigned persistent=s->persistent;
    noise_remote_clear(&p->remote);cookie_maker_init(&p->maker,p->remote.r_public);
    explicit_bzero(p->replies,sizeof p->replies);
    explicit_bzero(p->tcp,sizeof p->tcp);
    memset(s,0,sizeof *s);s->persistent=persistent;s->want=want;s->retry_at=m->now;
}
static void reset(struct mc *m){
    ++m->epoch;
    for(unsigned i=0;i<MP_PEERS;i++) if(m->node.peers[i].used){
        struct mp_peer *p=&m->node.peers[i];
        clear_peer(m,p,online(m));explicit_bzero(p->outbound_udp,sizeof p->outbound_udp);explicit_bzero(p->outbound_tcp,sizeof p->outbound_tcp);
    }
    explicit_bzero(&m->node.rx,sizeof m->node.rx);explicit_bzero(&m->node.tx,sizeof m->node.tx);
}
int mc_init(struct mc *m,uint32_t ip){memset(m,0,sizeof *m);return mp_init(&m->node,ip);}
int mc_add(struct mc *m,uint32_t ip,const uint8_t pub[32],unsigned persistent){
    if(persistent>3600) return EINVAL;
    int rc=mp_add(&m->node,ip,pub);if(rc) return rc;
    struct mc_peer *s=state(m,mp_by_ip(&m->node,ip));memset(s,0,sizeof *s);
    s->persistent=persistent;s->want=online(m);s->retry_at=m->now;return 0;
}
int mc_remove(struct mc *m,uint32_t ip){
    struct mp_peer *p=mp_by_ip(&m->node,ip);if(!p)return ENOENT;
    memset(state(m,p),0,sizeof(struct mc_peer));++m->epoch;return mp_remove(&m->node,ip);
}
int mc_enable(struct mc *m,int enabled,uint64_t now){
    int rc=time_ok(m,now);if(rc)return rc;enabled=!!enabled;
    if(m->enabled!=enabled){m->enabled=enabled;reset(m);}return 0;
}
int mc_sleep(struct mc *m,int sleeping,uint64_t now){
    int rc=time_ok(m,now);if(rc)return rc;sleeping=!!sleeping;
    if(m->sleeping!=sleeping){m->sleeping=sleeping;reset(m);}return 0;
}
static int event_start(struct mc *m,uint64_t now,struct mc_event *e){
    memset(e,0,sizeof *e);int rc=time_ok(m,now);e->epoch=m->epoch;
    if(rc)return rc;
    return online(m)?0:ECANCELED;
}
static int emit(struct mc_event *e,uint32_t peer,uint32_t type,const void *msg){
    int rc=mp_wire_encode(type,msg,e->bytes,sizeof e->bytes,&e->len);
    if(!rc){e->kind=MC_WIRE;e->peer=peer;}return rc;
}
static void established(struct mc *m,struct mc_peer *s,int initiator){
    s->established=1;s->initiator=initiator;s->birth=m->now;s->last_tx=m->now;
    s->pending=s->want=s->unanswered=s->passive=0;s->attempts=0;s->confirm_index=0;s->retry_at=m->now;
}
static int keep(struct mc *m,struct mp_peer *p,struct mc_event *e){
    struct mp_data d;int rc=mp_keepalive(&m->node,p->ip,&d);if(rc)return rc;
    struct mc_peer *s=state(m,p);s->last_tx=m->now;s->passive=0;return emit(e,p->ip,TN_PKT_DATA,&d);
}
static void expire(struct mc *m,struct mp_peer *p){
    struct mc_peer *s=state(m,p);
    if(s->established && m->now-s->birth>=REJECT_AFTER_TIME*SEC){
        int want=s->want || s->pending || s->persistent || s->unanswered;
        clear_peer(m,p,want);
    }
}
int mc_poll(struct mc *m,uint32_t ip,uint64_t now,struct mc_event *e){
    int rc=event_start(m,now,e);if(rc)return rc;
    struct mp_peer *p=mp_by_ip(&m->node,ip);if(!p)return ENOENT;
    struct mc_peer *s=state(m,p);expire(m,p);
    if(s->confirm_index && now>=s->retry_at){s->confirm_index=0;s->want=1;}
    if(s->established && ((s->initiator && now-s->birth>=REKEY_AFTER_TIME*SEC &&
        (s->persistent || (s->activity && now-s->last_activity<=ACTIVE))) ||
        (s->unanswered && now>=s->unanswered_at))) s->want=1;
    if((s->want || s->pending) && !s->confirm_index && now>=s->retry_at){
        if(s->attempts>=MAX_TIMER_HANDSHAKES){s->attempts=0;s->pending=0;s->retry_at=now+BACKOFF;return 0;}
        struct tn_pkt_initiation i;rc=mp_initiate(&m->node,ip,&i);
        ++s->attempts;s->retry_at=now+RETRY+retry_jitter();s->pending=1;s->want=1;
        if(rc)return rc;
        return emit(e,ip,TN_PKT_INITIATION,&i);
    }
    if(s->established && ((s->passive && now>=s->passive_at) ||
       (s->persistent && now-s->last_tx>=s->persistent*SEC))) return keep(m,p,e);
    return 0;
}
static uint32_t ip_at(const uint8_t *p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
int mc_send(struct mc *m,const uint8_t *p,size_t len,uint64_t now,struct mc_event *e){
    int rc=event_start(m,now,e);if(rc)return rc;
    if(len<20 || len>MP_MTU)return EINVAL;
    struct mp_peer *peer=mp_by_ip(&m->node,ip_at(p+16));if(!peer)return ENOENT;
    struct mc_peer *s=state(m,peer);expire(m,peer);
    /* Validate using the underlying policy/format gate even without session. */
    rc=mp_validate_out(&m->node,p,len);if(rc)return rc;
    if(!s->established || noise_remote_ready(&peer->remote)!=0){s->want=1;return EAGAIN;}
    struct mp_data d;rc=mp_seal_packet(&m->node,p,len,&d);
    if(rc){s->want=1;return rc==EAGAIN?EIO:rc;} /* only pre-encryption EAGAIN may retain plaintext */
    s->last_activity=s->last_tx=now;s->activity=1;s->passive=0;
    if(!s->unanswered){s->unanswered=1;s->unanswered_at=now+NEW_HANDSHAKE_TIMEOUT*SEC;}
    return emit(e,peer->ip,TN_PKT_DATA,&d);
}
int mc_receive(struct mc *m,const uint8_t *p,size_t len,uint64_t now,struct mc_event *e){
    int rc=event_start(m,now,e);if(rc)return rc;
    union {struct tn_pkt_initiation i;struct tn_pkt_response r;struct tn_pkt_cookie c;struct mp_data d;} msg;
    uint32_t t;rc=mp_wire_decode(p,len,&t,&msg,sizeof msg);if(rc)return rc;
    struct mp_peer *peer;struct mc_peer *s;
    if(t==TN_PKT_INITIATION){
        struct tn_pkt_response r;rc=mp_respond(&m->node,&msg.i,&r);if(rc)return rc;
        peer=mp_by_index(&m->node,r.s_idx);if(!peer)return EINVAL;s=state(m,peer);
        s->pending=0;s->attempts=0;s->want=0;s->confirm_index=r.s_idx;s->retry_at=now+NEW_HANDSHAKE_TIMEOUT*SEC+retry_jitter();
        return emit(e,peer->ip,TN_PKT_RESPONSE,&r);
    }
    if(t==TN_PKT_RESPONSE){
        peer=mp_by_index(&m->node,msg.r.r_idx);if(!peer)return ENOENT;
        rc=mp_finish(&m->node,&msg.r);if(rc)return rc;
        established(m,state(m,peer),1);return keep(m,peer,e);
    }
    if(t==TN_PKT_COOKIE)return mp_cookie(&m->node,&msg.c); /* retry on existing deadline */
    peer=mp_by_index(&m->node,msg.d.index);if(!peer)return ENOENT;s=state(m,peer);
    /* Crypto itself enforces key age. Policy failures never refresh timers. */
    size_t n=0;rc=mp_open_packet(&m->node,&msg.d,e->bytes,sizeof e->bytes,&n);if(rc)return rc;
    if(s->confirm_index==msg.d.index)established(m,s,0);
    s->unanswered=0;
    if(n){s->last_activity=now;s->activity=1;if(!s->passive){s->passive=1;s->passive_at=now+KEEPALIVE_TIMEOUT*SEC;}
        e->kind=MC_IP;e->peer=peer->ip;e->len=n;}
    return 0;
}
int mc_event_current(const struct mc *m,const struct mc_event *e){return online(m)&&e->epoch==m->epoch&&e->kind!=MC_NONE;}
void mc_fini(struct mc *m){mp_fini(&m->node);explicit_bzero(m,sizeof *m);}
