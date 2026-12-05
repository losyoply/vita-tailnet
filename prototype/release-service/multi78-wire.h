#ifndef VT_MULTI78_WIRE_H
#define VT_MULTI78_WIRE_H
#include "../4b38d/underlay_plan.h"
#include "packet-channel.h"
/* Exact VTD3 plan shared between the route owner and native worker.
 * Ordered peer IPs/keys and grants come from the authenticated NetMap.
 * All private keys remain in the Rust transport. */
typedef struct {NUPlan plan;PCPeer peers[ME_N];} Multi78Plan;
static inline int m78_decode(Multi78Plan *out,const uint8_t *b,size_t n){
 if(!out)return 0;
 memset(out,0,sizeof *out);if(!nu_decode(b,n,&out->plan))return 0;
 for(unsigned i=0;i<out->plan.network.count;i++){const NPPeer *p=&out->plan.network.peers[i];PCPeer *q=&out->peers[i];q->ip=p->ip;memcpy(q->key,p->key,32);q->count=p->count;for(unsigned j=0;j<p->count;j++)q->rule[j]=(PCRule){p->rules[j].protocol,p->rules[j].first,p->rules[j].last};}
 return 1;
}
static inline int m78_lane(const Multi78Plan *p,unsigned lane,const uint8_t key[32]){return p&&lane<p->plan.network.count&&!memcmp(p->peers[lane].key,key,32);}
static inline int m78_packet(const Multi78Plan *p,unsigned lane,const uint8_t *b,size_t n,int incoming){GPacket g;if(!p||lane>=p->plan.network.count||n>1280||!gp_parse(b,n,&g))return 0;uint32_t own=p->plan.network.own,peer=p->peers[lane].ip;return incoming?(g.src==peer&&g.dst==own):(g.src==own&&g.dst==peer);}
#endif
