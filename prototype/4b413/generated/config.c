#include "config.h"
static struct mc m;
static uint64_t generation;
static int active,valid,requested;
static int tail_ip(uint32_t ip){
#ifdef VT_ISOLATED_FIXTURE
    /* Diagnostic-only build cannot configure any real Tailnet address. */
    return ip==0xc612e601u||ip==0xc612e602u;
#else
    return (ip&0xffc00000u)==0x64400000u;
#endif
}
static int zero_key(const uint8_t *key){uint8_t x=0;for(unsigned i=0;i<32;i++)x|=key[i];return !x;}
int cfg_init(uint32_t ip,const uint8_t secret[32],uint8_t pub[32]){
    if(active||!tail_ip(ip)||zero_key(secret))return EINVAL;
    int rc=tnshim_init();if(rc)return rc;
    memset(&m,0,sizeof m);rc=mp_init_key(&m.node,ip,secret);
    if(rc){explicit_bzero(&m,sizeof m);tnshim_fini();return rc;}
    memcpy(pub,m.node.pub,32);active=1;generation=0;valid=requested=0;return 0;
}
static void drop_all(void){
    (void)mc_enable(&m,0,m.now);
    for(unsigned i=0;i<MP_PEERS;i++)if(m.node.peers[i].used)(void)mc_remove(&m,m.node.peers[i].ip);
    valid=0;
}
int cfg_revoke(uint64_t gen){if(!active)return EINVAL;if(gen<=generation)return EALREADY;drop_all();generation=gen;return 0;}
int cfg_apply(const struct cfg_snapshot *s){
    if(!active||!s)return EINVAL;
    if(s->generation<=generation)return EALREADY;
    /* All validation before installing a grant. Invalid newer input revokes. */
    int rc=EINVAL;
    if(s->ip!=m.node.ip||s->count>MP_PEERS)goto reject;
    for(unsigned i=0;i<s->count;i++){
        const struct cfg_peer *p=&s->peers[i];
        if(!tail_ip(p->ip)||p->ip==s->ip||zero_key(p->key)||!memcmp(p->key,m.node.pub,32)||p->count>MP_RULES)goto reject;
        for(unsigned j=0;j<i;j++)if(p->ip==s->peers[j].ip||!memcmp(p->key,s->peers[j].key,32))goto reject;
        for(unsigned j=0;j<p->count;j++){
            const struct mp_rule *r=&p->rules[j];
            if((r->direction!=MP_IN&&r->direction!=MP_OUT)||(r->protocol!=6&&r->protocol!=17)||!mp_rule_valid(r))goto reject;
        }
    }
    /* Deliberately reset all sessions on every snapshot; serialized so no
     * intermediate config is externally observable through this wrapper. */
    drop_all();generation=s->generation;
    for(unsigned i=0;i<s->count;i++){
        const struct cfg_peer *p=&s->peers[i];
        rc=mc_add(&m,p->ip,p->key,0);if(rc)goto reject;
        rc=mp_policy(&m.node,p->ip,p->rules,p->count);if(rc)goto reject;
    }
    valid=1;return mc_enable(&m,requested,m.now);
reject:
    drop_all();generation=s->generation;return rc;
}
int cfg_originate(void){if(!active||!valid||requested||m.enabled)return EACCES;m.node.originate=1;return 0;}
int cfg_enable(int enabled){if(!active)return EINVAL;requested=!!enabled;return mc_enable(&m,valid&&requested,m.now);}
/* Trusted serialized scheduler clock, with margin for all timer additions. */
int cfg_clock(uint64_t now){if(!active||now<m.now||now>UINT64_MAX-1000000u)return EINVAL;m.now=now;return 0;}
int cfg_key(uint32_t ip,uint8_t out[32]){if(!out)return EINVAL;memset(out,0,32);if(!cfg_ready())return ECANCELED;struct mp_peer *p=mp_by_ip(&m.node,ip);if(!p)return ENOENT;memcpy(out,p->remote.r_public,32);return 0;}
int cfg_validate_ip(const uint8_t *p,size_t n){return !p?EINVAL:!cfg_ready()?ECANCELED:mp_validate_out(&m.node,p,n);}
int cfg_ready(void){return active&&valid&&m.enabled&&!m.sleeping;}
uint32_t cfg_local_ip(void){return active?m.node.ip:0;}
int cfg_has_peer(uint32_t ip){return active&&mp_by_ip(&m.node,ip)!=NULL;}
uint32_t cfg_peer_ip(const uint8_t key[32]){if(active)for(unsigned i=0;i<MP_PEERS;i++)if(m.node.peers[i].used&&!memcmp(m.node.peers[i].remote.r_public,key,32))return m.node.peers[i].ip;return 0;}
int cfg_peer_count(void){int n=0;if(active)for(unsigned i=0;i<MP_PEERS;i++)n+=!!m.node.peers[i].used;return n;}
int cfg_allowed(uint32_t ip,uint8_t dir,uint8_t proto,uint16_t port){
    if(!cfg_ready())return 0;
    struct mp_peer *p=mp_by_ip(&m.node,ip);if(!p)return 0;
    for(unsigned i=0;i<p->rule_count;i++)if(p->rules[i].direction==dir&&p->rules[i].protocol==proto&&mp_rule_match(&p->rules[i],port))return 1;
    return 0;
}
/* Exercise manager gating and actual Noise initiation; no socket. */
int cfg_handshake_probe(uint32_t peer){struct mc_event e;if(!active)return EINVAL;int rc=mc_poll(&m,peer,m.now,&e);return rc?rc:(e.kind==MC_WIRE&&e.len==148?0:EAGAIN);}
/* Test-only peer: produce one authorized TCP packet and retain another
 * already-encrypted packet for the caller's later revocation test. */
#ifdef TN_SHIM_HOST
int cfg_test_old_packet(uint32_t ip,const uint8_t secret[32],uint8_t *old,size_t cap,size_t *len){
    static struct mp_node remote;
    struct mc_event e;struct tn_pkt_initiation i;struct tn_pkt_response r;struct mp_data d;
    uint8_t wire[MP_WIRE_MAX],p[40]={0};size_t n;uint32_t type;
    *len=0;if(!cfg_ready())return EINVAL;
    int rc=mp_init_key(&remote,ip,secret);if(rc)return rc;
    const struct mp_rule rule={MP_OUT,6,21,21};
    if((rc=mp_add(&remote,m.node.ip,m.node.pub)) || (rc=mp_policy(&remote,m.node.ip,&rule,1)))goto done;
    if((rc=mp_initiate(&remote,m.node.ip,&i)) || (rc=mp_wire_encode(TN_PKT_INITIATION,&i,wire,sizeof wire,&n)))goto done;
    if((rc=mc_receive(&m,wire,n,m.now,&e)))goto done;
    if(e.kind!=MC_WIRE){rc=EINVAL;goto done;}
    if((rc=mp_wire_decode(e.bytes,e.len,&type,&r,sizeof r)))goto done;
    if(type!=TN_PKT_RESPONSE){rc=EINVAL;goto done;}
    if((rc=mp_finish(&remote,&r)) || (rc=mp_keepalive(&remote,m.node.ip,&d)) || (rc=mp_wire_encode(TN_PKT_DATA,&d,wire,sizeof wire,&n)) || (rc=mc_receive(&m,wire,n,m.now,&e)))goto done;
    p[0]=0x45;p[3]=40;p[8]=64;p[9]=6;p[20]=4;p[21]=1;p[23]=21;p[32]=0x50;
    for(int j=0;j<4;j++){p[12+j]=ip>>(24-j*8);p[16+j]=m.node.ip>>(24-j*8);}
    unsigned sum=0;for(int j=0;j<20;j+=2)sum+=((unsigned)p[j]<<8)|p[j+1];while(sum>>16)sum=(sum&65535)+(sum>>16);p[10]=(~sum)>>8;p[11]=~sum;
    if((rc=mp_seal_packet(&remote,p,sizeof p,&d)) || (rc=mp_wire_encode(TN_PKT_DATA,&d,wire,sizeof wire,&n)) || (rc=mc_receive(&m,wire,n,m.now,&e)))goto done;
    if(e.kind!=MC_IP||e.len!=sizeof p||memcmp(e.bytes,p,sizeof p)){rc=EINVAL;goto done;}
    if(!(rc=mp_seal_packet(&remote,p,sizeof p,&d)))rc=mp_wire_encode(TN_PKT_DATA,&d,old,cap,len);
done:
    mp_fini(&remote);return rc;
}
int cfg_test_receive(const uint8_t *wire,size_t len){struct mc_event e;if(!active)return EINVAL;int rc=mc_receive(&m,wire,len,m.now,&e);return rc?rc:(e.kind==MC_IP?0:EINVAL);}
#endif
uint64_t cfg_epoch(void){return m.epoch;}
int cfg_sleep(int sleeping){if(!active)return EINVAL;return mc_sleep(&m,sleeping,m.now);}
static int gate(uint64_t epoch,struct cfg_event *out){memset(out,0,sizeof *out);if(!cfg_ready())return ECANCELED;return epoch==m.epoch?0:ESTALE;}
static int export_event(const struct mc_event *e,struct cfg_event *out){
    if(e->kind==MC_NONE)return 0;
    struct mp_peer *p=mp_by_ip(&m.node,e->peer);if(!p||e->len>sizeof out->bytes||!mc_event_current(&m,e))return EINVAL;
    out->epoch=e->epoch;out->kind=e->kind;out->ip=e->peer;out->len=e->len;memcpy(out->key,p->remote.r_public,32);memcpy(out->bytes,e->bytes,e->len);return 0;
}
int cfg_poll_wire(uint32_t ip,uint64_t epoch,struct cfg_event *out){
    int rc=gate(epoch,out);if(rc)return rc;struct mc_event e;rc=mc_poll(&m,ip,m.now,&e);return rc?rc:export_event(&e,out);
}
int cfg_send_ip(const uint8_t *p,size_t len,uint64_t epoch,struct cfg_event *out){
    int rc=gate(epoch,out);if(rc)return rc;struct mc_event e;rc=mc_send(&m,p,len,m.now,&e);return rc?rc:export_event(&e,out);
}
int cfg_receive_wire(const uint8_t key[32],const uint8_t *p,size_t len,uint64_t epoch,struct cfg_event *out){
    int rc=gate(epoch,out);if(rc)return rc;
    union {struct tn_pkt_initiation i;struct tn_pkt_response r;struct tn_pkt_cookie c;struct mp_data d;} msg;
    uint32_t type;rc=mp_wire_decode(p,len,&type,&msg,sizeof msg);if(rc)return rc;
    struct mp_peer *peer=NULL;
    if(type==TN_PKT_INITIATION){
        for(unsigned i=0;i<MP_PEERS;i++)if(m.node.peers[i].used&&!memcmp(m.node.peers[i].remote.r_public,key,32))peer=&m.node.peers[i];
    }else{
        uint32_t index=type==TN_PKT_RESPONSE?msg.r.r_idx:type==TN_PKT_COOKIE?msg.c.r_idx:msg.d.index;
        peer=mp_by_index(&m.node,index);
    }
    if(!peer||memcmp(peer->remote.r_public,key,32))return EACCES;
    /* Initiation has no receiver index: constrain authenticated Noise lookup
     * BEFORE mutating the remote handshake. Clear borrowed pointer on return. */
    struct mc_event e;m.node.expected_initiator=key;
    rc=mc_receive(&m,p,len,m.now,&e);m.node.expected_initiator=NULL;
    if(rc)return rc;
    if(e.kind!=MC_NONE&&e.peer!=peer->ip)return EACCES;
    return export_event(&e,out);
}
/* Test-only remote peers; never linked into a production IPC service. */
#ifdef TN_SHIM_HOST
static struct mp_node remotes[MP_PEERS];
static int remote_used[MP_PEERS];
int cfg_remote_init(unsigned slot,uint32_t ip,const uint8_t secret[32]){
    if(!active||slot>=MP_PEERS||remote_used[slot])return EINVAL;
    int rc=mp_init_key(&remotes[slot],ip,secret);if(rc)return rc;remote_used[slot]=1;
    const struct mp_rule rules[]={{MP_IN,17,1,65535},{MP_OUT,17,1,65535},{MP_IN,6,1,65535},{MP_OUT,6,1,65535}};
    rc=mp_add(&remotes[slot],m.node.ip,m.node.pub);if(!rc)rc=mp_policy(&remotes[slot],m.node.ip,rules,4);return rc;
}
void cfg_remote_close(void){for(unsigned i=0;i<MP_PEERS;i++)if(remote_used[i]){mp_fini(&remotes[i]);remote_used[i]=0;}}
int cfg_remote_start(unsigned slot,uint8_t *out,size_t cap,size_t *len){
    *len=0;if(slot>=MP_PEERS||!remote_used[slot])return EINVAL;
    struct tn_pkt_initiation i;int rc=mp_initiate(&remotes[slot],m.node.ip,&i);return rc?rc:mp_wire_encode(TN_PKT_INITIATION,&i,out,cap,len);
}
int cfg_remote_recv(unsigned slot,const uint8_t *p,size_t n,uint8_t *out,size_t cap,size_t *len,int *kind){
    *len=0;*kind=0;if(slot>=MP_PEERS||!remote_used[slot])return EINVAL;
    struct mp_node *r=&remotes[slot];union {struct tn_pkt_initiation i;struct tn_pkt_response r;struct tn_pkt_cookie c;struct mp_data d;} msg;
    uint32_t t;int rc=mp_wire_decode(p,n,&t,&msg,sizeof msg);if(rc)return rc;
    if(t==TN_PKT_INITIATION){struct tn_pkt_response response;rc=mp_respond(r,&msg.i,&response);if(!rc){rc=mp_wire_encode(TN_PKT_RESPONSE,&response,out,cap,len);if(!rc)*kind=1;}}
    else if(t==TN_PKT_RESPONSE){struct mp_data d;rc=mp_finish(r,&msg.r);if(!rc)rc=mp_keepalive(r,m.node.ip,&d);if(!rc){rc=mp_wire_encode(TN_PKT_DATA,&d,out,cap,len);if(!rc)*kind=1;}}
    else if(t==TN_PKT_DATA){rc=mp_open_packet(r,&msg.d,out,cap,len);if(!rc&&*len)*kind=2;}
    else rc=EINVAL;
    return rc;
}
int cfg_remote_send(unsigned slot,const uint8_t *p,size_t n,uint8_t *out,size_t cap,size_t *len){
    *len=0;if(slot>=MP_PEERS||!remote_used[slot])return EINVAL;
    struct mp_data d;int rc=mp_seal_packet(&remotes[slot],p,n,&d);return rc?rc:mp_wire_encode(TN_PKT_DATA,&d,out,cap,len);
}
void cfg_test_advance(unsigned ms){tnshim_host_advance_ns((uint64_t)ms*1000000);m.now+=ms;}
#endif
void cfg_close(void){if(active){drop_all();mc_fini(&m);tnshim_fini();}active=valid=requested=0;generation=0;}
