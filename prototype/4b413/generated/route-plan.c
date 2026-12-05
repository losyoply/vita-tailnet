#include "route-plan.h"
static int tail(uint32_t ip){return (ip&0xffc00000u)==0x64400000u;}
static int same(const struct vr_entry *a,const struct vr_entry *b){return a->dst==b->dst&&a->local==b->local&&a->ifindex==b->ifindex&&a->owner==b->owner;}
static int valid(const struct vr_spec *s){
    if(!s||!tail(s->local)||!s->ifindex||!s->wifi||!s->mask||s->count>MP_PEERS||s->endpoint_count>8)return 0;
    uint32_t inv=~s->mask;if(inv&(inv+1))return 0;
    if((s->local&s->mask)==(s->wifi&s->mask))return 0;
    for(unsigned i=0;i<s->endpoint_count;i++)if(s->endpoints[i]==s->local)return 0;
    for(unsigned i=0;i<s->count;i++){
        uint32_t ip=s->peers[i];if(!tail(ip)||ip==s->local||(ip&s->mask)==(s->wifi&s->mask))return 0;
        for(unsigned j=0;j<i;j++)if(ip==s->peers[j])return 0;
        for(unsigned j=0;j<s->endpoint_count;j++)if(ip==s->endpoints[j])return 0;
    }return 1;
}
int vr_clear(struct vr_plan *p,const struct vr_backend *b){
    p->ready=0;int err=0;unsigned left=0;
    for(unsigned i=0;i<p->count;i++){
        struct vr_entry e=p->pending[i],actual={0};int q=b->lookup(b->ctx,e.dst,&actual);
        if(q==0)continue;
        if(q==1&&!same(&e,&actual))continue; /* foreign replacement, never touch */
        if(q==1&&!b->remove(b->ctx,&e))continue;
        /* Failed/ambiguous removal stays tracked for explicit retry. */
        p->pending[left++]=e;err=EIO;
    }
    for(unsigned i=left;i<MP_PEERS;i++)memset(&p->pending[i],0,sizeof p->pending[i]);
    p->count=left;return err;
}
int vr_apply(struct vr_plan *p,const struct vr_spec *s,uint64_t owner,const struct vr_backend *b){
    if(!owner||owner<=p->owner)return EALREADY;
    p->owner=owner;
    /* Invalid newer settings stop existing routes, rather than retain grants. */
    if(vr_clear(p,b))return EIO;
    if(!valid(s))return EINVAL;
    for(unsigned i=0;i<s->count;i++){
        struct vr_entry e={s->peers[i],s->local,s->ifindex,owner},actual={0};
        if(b->lookup(b->ctx,e.dst,&actual)!=0){(void)vr_clear(p,b);return EBUSY;}
        /* Record intent BEFORE write, including ambiguous add outcome. */
        p->pending[p->count++]=e;
        if(b->add(b->ctx,&e)||b->lookup(b->ctx,e.dst,&actual)!=1||!same(&e,&actual)){
            (void)vr_clear(p,b);return EIO;
        }
    }
    p->ready=1;return 0;
}
int vr_contains(const struct vr_plan *p,uint32_t ip){if(!p->ready)return 0;for(unsigned i=0;i<p->count;i++)if(p->pending[i].dst==ip)return 1;return 0;}
static void le16(uint8_t *p,uint16_t v){p[0]=v;p[1]=v>>8;}
static void le32(uint8_t *p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=v>>(8*i);}
static uint32_t rdle(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static void sa(uint8_t *p,uint32_t ip){p[0]=16;p[1]=2;for(unsigned i=0;i<4;i++)p[4+i]=ip>>(24-8*i);}
/* Reference layout: routes.c RTM_HDR=0x4c, RTM_VERSION=3,
 * RTA_DST/GATEWAY/NETMASK, UP|STATIC. /32 behavior requires hardware proof. */
int vr_message(const struct vr_entry *e,unsigned type,uint32_t seq,uint8_t out[VR_MSG_SIZE]){
    memset(out,0,VR_MSG_SIZE);
    if(!e||!tail(e->dst)||!tail(e->local)||e->dst==e->local||!e->ifindex||!e->owner||!seq||(type!=1&&type!=2))return EINVAL;
    le16(out,VR_MSG_SIZE);out[2]=3;out[3]=type;le32(out+8,0x801);le32(out+12,7);le32(out+20,seq);
    sa(out+76,e->dst);sa(out+92,e->local);sa(out+108,0xffffffffu);return 0;
}
int vr_ack(const uint8_t *p,size_t n,unsigned type,uint32_t seq,uint32_t pid){
    if(!p||n<76||n>65535||((size_t)p[0]|(size_t)p[1]<<8)!=n||p[2]!=3||p[3]!=type||rdle(p+20)!=seq||rdle(p+16)!=pid)return EINVAL;
    return rdle(p+24)?EIO:0; /* ACK alone is not ownership/readback proof */
}
