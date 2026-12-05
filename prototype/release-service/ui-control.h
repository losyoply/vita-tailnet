#ifndef VT_SERVICE_UI_CONTROL_H
#define VT_SERVICE_UI_CONTROL_H
#include "../release-ui/control.h"
#include "runner.h"
/* Service-side command admission; calls the real runner, not UI display
 * state. Selection changes require a backend transaction callback before
 * acceptance. Probe is never a start request. Single supervisor owner. */
typedef struct {uint64_t instance,client,ack,revision,command;unsigned error;UiSelection selected;} ServiceControl;
typedef int (*CtSelect)(void *,const UiSelection *);
static inline int sc_init(ServiceControl *s,uint64_t instance,const UiSelection *selected){if(!instance||!ui_selection_valid(selected))return 0;memset(s,0,sizeof *s);s->instance=instance;s->selected=*selected;return 1;}
static inline int sc_request(ServiceControl *s,ReleaseRunner *r,const CtRequest *q,uint64_t now,CtSelect select,void *ctx){if(!ct_request_valid(q)||!ct_recent(now,q->issued))return 0;
 if(q->op==CT_PROBE){if(q->client==s->client&&q->seq<=s->ack)return 0;s->client=q->client;s->ack=q->seq;s->error=0;return 1;}
 if(q->instance!=s->instance||q->client!=s->client||q->seq<=s->ack)return 0;
 s->ack=q->seq;s->error=0;
 if(q->op==CT_SELECT){if(!select||!select(ctx,&q->selected)){s->error=1;return 0;}s->selected=q->selected;return 1;}
 if(q->op==CT_START&&(!s->selected.count||memcmp(&s->selected,&q->selected,sizeof s->selected))){s->error=2;return 0;}
 if(s->command==UINT64_MAX||!rp_request(r,++s->command,q->op==CT_START)){s->error=3;return 0;}return 1;}
static inline int sc_snapshot(ServiceControl *s,RSView v,const UiPeer *peers,unsigned count,uint64_t now,CtStatus *out){if(!s->client||!s->ack||s->revision==UINT64_MAX||count>UI_MAX_PEERS||(!peers&&count))return 0;
 memset(out,0,sizeof *out);out->seq=++s->revision;out->instance=s->instance;out->client=s->client;out->ack=s->ack;out->stamp=now;out->desired=v.wanted;out->status=v.state;out->ip=v.ip;out->auth=v.auth;out->routes=v.routes;out->forward=v.forward;out->count=count;out->error=s->error;
 for(unsigned i=0;i<count;i++){out->peers[i]=peers[i];out->peers[i].selected=ui_selection_contains(&s->selected,peers[i].key);if(v.state!=RS_UI_ON||!out->peers[i].selected)out->peers[i].path=UI_PATH_UNKNOWN;}
 ct_status_seal(out);return ct_status_valid(out);}
#endif
