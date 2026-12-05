#ifndef VT_MANAGED83_H
#define VT_MANAGED83_H
/* Transitional synchronous native service control. One writer; the real
 * transport calls this on the supervisor thread, never a UI or callback.
 * First integration candidate: one explicit START and STOP, no fixture
 * packets. A later outer lifecycle will make same-wake reopens possible. */
#include "../release-ui/control.h"
typedef struct {uint64_t instance,client,ack,seq,last_issue;unsigned wanted,phase,error,started,count;UiSelection selection;UiPeer peers[UI_MAX_PEERS];} Managed83;
static inline int m83_catalog(Managed83 *s,const UiPeer *p,unsigned n){if(n>UI_MAX_PEERS||(!p&&n))return 0;for(unsigned i=0;i<n;i++){if(!ui_key_nonzero(p[i].key)||!memchr(p[i].name,0,64)||(p[i].ip&0xffc00000u)!=0x64400000u)return 0;for(unsigned j=0;j<i;j++)if(!memcmp(p[i].key,p[j].key,32)||p[i].ip==p[j].ip)return 0;}memset(s->peers,0,sizeof s->peers);if(n)memcpy(s->peers,p,n*sizeof *p);s->count=n;return 1;}
static inline int m83_has(const Managed83 *s,const uint8_t *key){for(unsigned i=0;i<s->count;i++)if(!memcmp(s->peers[i].key,key,32))return 1;return 0;}
typedef int (*M83Save)(void *,const UiSelection *);
static inline int m83_request(Managed83 *s,const CtRequest *q,uint64_t now,M83Save save,void *ctx){if(!ct_request_valid(q)||!ct_recent(now,q->issued)||q->issued<s->last_issue)return 0;
 if(q->op==CT_PROBE){if(q->client==s->client&&q->seq<=s->ack)return 0;s->client=q->client;s->ack=q->seq;s->last_issue=q->issued;s->error=0;return 1;}
 if(q->instance!=s->instance||q->client!=s->client||q->seq<=s->ack)return 0;
 s->ack=q->seq;s->last_issue=q->issued;s->error=0;
 if(q->op==CT_STOP){s->wanted=0;if(s->phase!=UI_OFF)s->phase=UI_STOPPING;return 1;}
 if(q->op==CT_SELECT){if(s->phase!=UI_OFF||s->started){s->error=1;return 0;}for(unsigned i=0;i<q->selected.count;i++)if(!m83_has(s,q->selected.keys[i])&&!ui_selection_contains(&s->selection,q->selected.keys[i])){s->error=2;return 0;}if(!save||!save(ctx,&q->selected)){s->error=3;return 0;}s->selection=q->selected;return 1;}
 if(s->started||s->phase!=UI_OFF||!s->selection.count||memcmp(&s->selection,&q->selected,sizeof s->selection)){s->error=4;return 0;}
 for(unsigned i=0;i<s->selection.count;i++)if(!m83_has(s,s->selection.keys[i])){s->error=2;return 0;}
 s->wanted=s->started=1;s->phase=UI_STARTING;return 1;}
static inline int m83_snapshot(Managed83 *s,uint64_t now,uint32_t ip,unsigned proof,CtStatus *o){if(!s->instance||!s->client||!s->ack||s->seq==UINT64_MAX)return 0;memset(o,0,sizeof *o);o->seq=++s->seq;o->instance=s->instance;o->client=s->client;o->ack=s->ack;o->stamp=now;o->desired=s->wanted;o->status=s->phase;o->count=s->count;o->error=s->error;
 if(s->phase==UI_ON){if(!proof||!s->wanted)return 0;o->ip=ip;o->auth=o->routes=o->forward=1;}
 for(unsigned i=0;i<s->count;i++){o->peers[i]=s->peers[i];o->peers[i].selected=ui_selection_contains(&s->selection,s->peers[i].key);if(s->phase!=UI_ON||!o->peers[i].selected)o->peers[i].path=UI_PATH_UNKNOWN;}ct_status_seal(o);return ct_status_valid(o);}
#endif
