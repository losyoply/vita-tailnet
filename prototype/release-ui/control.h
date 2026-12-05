#ifndef VT_UI_CONTROL_H
#define VT_UI_CONTROL_H
#include "model.h"
/* Local single-writer files, two alternating slots. CRC detects torn
 * writes, not malicious local modification. Never use this as a network
 * authorization boundary. Public peer keys only; no private credentials.
 * Every command is tied to a freshly challenged running service instance. */
enum { CT_PROBE=1,CT_START,CT_STOP,CT_SELECT };
typedef struct {uint8_t magic[4];uint32_t crc;uint64_t seq;UiSelection selected;} CtConfig;
typedef struct {uint8_t magic[4];uint32_t crc;uint64_t seq,instance,client,issued;uint32_t op,reserved;UiSelection selected;} CtRequest;
typedef struct {uint8_t magic[4];uint32_t crc;uint64_t seq,instance,client,ack,stamp;uint32_t desired,status,ip,auth,routes,forward,count,error;UiPeer peers[UI_MAX_PEERS];} CtStatus;
static inline uint32_t ct_crc(const void *v,size_t n){const uint8_t *b=v;uint32_t c=~0u;for(size_t i=0;i<n;i++){c^=(i>=4&&i<8)?0:b[i];for(unsigned j=0;j<8;j++)c=(c>>1)^(0xedb88320u&-(c&1u));}return ~c;}
static inline int ct_config_valid(const CtConfig *c){return c&&!memcmp(c->magic,"VTC1",4)&&c->seq&&ui_selection_valid(&c->selected)&&c->crc==ct_crc(c,sizeof *c);}
static inline void ct_config_seal(CtConfig *c){memcpy(c->magic,"VTC1",4);c->crc=ct_crc(c,sizeof *c);}
static inline int ct_request_valid(const CtRequest *r){return r&&!memcmp(r->magic,"VTQ1",4)&&r->seq&&r->client&&r->issued&&r->op>=CT_PROBE&&r->op<=CT_SELECT&&!r->reserved&&(r->op==CT_PROBE?!r->instance:!!r->instance)&&ui_selection_valid(&r->selected)&&r->crc==ct_crc(r,sizeof *r);}
static inline void ct_request_seal(CtRequest *r){memcpy(r->magic,"VTQ1",4);r->crc=ct_crc(r,sizeof *r);}
static inline int ct_status_valid(const CtStatus *s){if(!s||memcmp(s->magic,"VTR1",4)||!s->seq||!s->instance||!s->client||!s->ack||!s->stamp||s->count>UI_MAX_PEERS||s->desired>1||s->status>UI_ERROR||s->auth>1||s->routes>1||s->forward>1||s->crc!=ct_crc(s,sizeof *s))return 0;
 if(s->status==UI_ON){if(!s->desired||!s->auth||!s->routes||!s->forward||(s->ip&0xffc00000u)!=0x64400000u)return 0;}else if(s->ip||s->auth||s->routes||s->forward)return 0;
 if((s->status==UI_STARTING||s->status==UI_RECONNECTING)&&!s->desired)return 0;
 unsigned selected=0;for(unsigned i=0;i<s->count;i++){const UiPeer *p=&s->peers[i];if(!ui_key_nonzero(p->key)||!memchr(p->name,0,sizeof p->name)||p->selected>1||p->path>UI_PATH_LAST_DERP||(s->status!=UI_ON&&p->path!=UI_PATH_UNKNOWN)||(p->path!=UI_PATH_UNKNOWN&&!p->selected))return 0;selected+=p->selected;for(unsigned j=0;j<i;j++)if(!memcmp(p->key,s->peers[j].key,32))return 0;}return selected<=UI_MAX_SELECTED;}
static inline void ct_status_seal(CtStatus *s){memcpy(s->magic,"VTR1",4);s->crc=ct_crc(s,sizeof *s);}
/* A persisted catalogue is display-only, never a service observation or
 * authorization. Selection comes from the durable config, not stale status. */
static inline int ct_cached_catalog(UiModel *m,const CtStatus *s,const UiSelection *selection){if(!m||!ct_status_valid(s)||!ui_selection_valid(selection))return 0;m->count=s->count;m->generation=0;m->requested=0;m->ip=0;m->status=UI_OFF;m->focus=m->scroll=0;memset(m->peers,0,sizeof m->peers);for(unsigned i=0;i<s->count;i++){m->peers[i]=s->peers[i];m->peers[i].path=UI_PATH_UNKNOWN;m->peers[i].selected=ui_selection_contains(selection,m->peers[i].key);}return 1;}
static inline int ct_recent(uint64_t now,uint64_t stamp){return stamp&&now>=stamp&&now-stamp<=3000000ull;}
typedef struct {uint64_t client,request,instance,seen;unsigned verified;} CtClient;
static inline int ct_accept(CtClient *c,UiModel *m,const CtStatus *s,uint64_t now){if(!ct_status_valid(s)||!ct_recent(now,s->stamp)||s->client!=c->client||s->ack!=c->request||(c->instance&&s->instance!=c->instance)||s->seq<=c->seen)return 0;
 if(!ui_observe(m,s->seq,s->desired,s->status,s->ip,s->auth,s->routes,s->forward))return 0;
 m->count=s->count;memcpy(m->peers,s->peers,sizeof m->peers);if(m->focus>=m->count)m->focus=m->count?m->count-1:0;if(m->scroll>m->focus)m->scroll=m->focus;
 c->instance=s->instance;c->seen=s->seq;c->verified=1;return 1;}
#endif
