#ifndef VT_TWO_ROUTE_PROOF_H
#define VT_TWO_ROUTE_PROOF_H
#include "../4b2f2/route-detail.h"
/* Isolated benchmark subnet, NOT real Tailnet route installation. Reuse
 * the connected-prefix method from 40 with a /29 to fit two test peers.
 * Default route snapshots must match before/after; never infer ownership
 * of a route from the destination alone. */
#define MR_NET 0xc612e600u
#define MR_LOCAL (MR_NET+1u)
#define MR_MASK 0xfffffff8u
#define MR_A (MR_NET+2u)
#define MR_B (MR_NET+3u)
typedef struct {Detail base;unsigned wifi,virt;uint64_t owner;unsigned captured,active;} MRProof;
typedef int (*MRRead)(void *,uint32_t,int,const char *,Detail *);
static inline int mr_same(const Detail *a,const Detail *b){return a->flags==b->flags&&a->dst==b->dst&&a->mask==b->mask&&a->ifa==b->ifa&&a->gw==b->gw&&a->gw_family==b->gw_family&&a->gw_link==b->gw_link&&a->index==b->index&&a->link_index==b->link_index&&a->name_match==b->name_match&&a->have==b->have&&a->mask_family==b->mask_family;}
static inline int mr_default(const Detail *d,unsigned wifi){return interface_exact(d,wifi)&&route_live(d)&&(d->flags&RF_GATEWAY)&&!(d->flags&(RF_HOST|RF_LLINFO))&&(d->have&(RD_DST|RD_MASK|RD_IFA|RD_GW))==(RD_DST|RD_MASK|RD_IFA|RD_GW)&&!d->dst&&!d->mask&&d->ifa&&d->gw_family==2&&d->gw;}
static inline int mr_scan(MRProof *p,MRRead read,void *ctx){Detail d={0};if(!read(ctx,0,1,"wlan0",&d)||!mr_default(&d,p->wifi)||!mr_same(&p->base,&d))return 0;for(unsigned i=0;i<8;i++){if(!read(ctx,MR_NET+i,0,"wlan0",&d)||!mr_default(&d,p->wifi)||!mr_same(&p->base,&d))return 0;}return 1;}
static inline int mr_capture(MRProof *p,unsigned wifi,unsigned virt,uint64_t owner,MRRead read,void *ctx){if(!p||p->captured||!wifi||!virt||wifi==virt||!owner||!read)return 0;MRProof q={0};q.wifi=wifi;q.virt=virt;q.owner=owner;if(!read(ctx,0,1,"wlan0",&q.base)||!mr_default(&q.base,wifi)||!mr_scan(&q,read,ctx))return 0;q.captured=1;*p=q;return 1;}
static inline int mr_net(const Detail *d,unsigned idx){return interface_exact(d,idx)&&route_live(d)&&!(d->flags&(RF_GATEWAY|RF_HOST|RF_LLINFO))&&(d->have&(RD_DST|RD_MASK|RD_IFA|RD_GW))==(RD_DST|RD_MASK|RD_IFA|RD_GW)&&d->dst==MR_NET&&d->mask==MR_MASK&&d->ifa==MR_LOCAL&&((d->gw_family==2&&d->gw==MR_LOCAL)||(d->gw_family==18&&d->gw_link==idx));}
static inline int mr_peer(const Detail *d,unsigned idx,uint32_t ip){if(ip!=MR_A&&ip!=MR_B)return 0;if(mr_net(d,idx))return 1;return interface_exact(d,idx)&&route_live(d)&&(d->flags&(RF_HOST|RF_LLINFO))==(RF_HOST|RF_LLINFO)&&(d->have&(RD_DST|RD_IFA|RD_GW))==(RD_DST|RD_IFA|RD_GW)&&d->dst==ip&&d->ifa==MR_LOCAL&&(!(d->have&RD_MASK)||d->mask==UINT32_MAX)&&d->gw_family==18&&d->gw_link==idx;}
static inline int mr_verify(MRProof *p,uint64_t owner,MRRead read,void *ctx){if(!p)return 0;p->active=0;if(!p->captured||p->owner!=owner||!read)return 0;Detail d={0},a={0},b={0},net={0};if(!read(ctx,0,1,"wlan0",&d)||!mr_same(&p->base,&d)||!read(ctx,MR_NET,1,"other0",&net)||!mr_net(&net,p->virt)||!read(ctx,MR_A,0,"other0",&a)||!mr_peer(&a,p->virt,MR_A)||!read(ctx,MR_B,0,"other0",&b)||!mr_peer(&b,p->virt,MR_B)||net.pid!=a.pid||net.pid!=b.pid||d.pid!=net.pid)return 0;p->active=1;return 1;}
static inline int mr_restored(MRProof *p,MRRead read,void *ctx){if(!p||!p->captured||!read)return 0;p->active=0;return mr_scan(p,read,ctx);}
#endif
