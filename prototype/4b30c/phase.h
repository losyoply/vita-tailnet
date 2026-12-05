#ifndef VT41_PHASE_H
#define VT41_PHASE_H
#include "contract.h"
/* Model of trusted launcher/worker coordination, not permission to modify
 * OS routes. All observations must originate from the trusted adapters. */
enum { PH_NEW,PH_PREPARED,PH_CONFIGURED,PH_LINKED,PH_RUNNING,PH_STOPPING,PH_QUIET,PH_CLEAN,PH_FAULT };
enum { PH_START_MS=60000,PH_RUN_MS=110000,PH_STOP_MS=15000 };
typedef struct {uint64_t begin,last,at;unsigned phase,success,failure;} Phase;
typedef struct {int preflight,key_ready,allocator,alias,route,link,bound,user_done,peer_a,peer_b,drained,user_closed,worker_done,exact_alias,restored;} Evidence;
static inline int ph_stop(Phase *s,uint64_t now,unsigned why){s->success=0;s->failure=why;s->phase=PH_STOPPING;s->at=now;return 0;}
static inline int ph_step(Phase *s,uint64_t now,unsigned gate,const Evidence *e,int fault){if(!s||!e||s->phase>=PH_CLEAN)return -1;if(now<s->last){s->failure=1;s->phase=PH_FAULT;return -1;}s->last=now;
 if(s->phase<PH_STOPPING&&(fault||gate==G_STOP))return ph_stop(s,now,2);
 if(s->phase<PH_RUNNING&&now-s->begin>=PH_START_MS)return ph_stop(s,now,3);
 if(s->phase==PH_RUNNING&&now-s->at>=PH_RUN_MS)return ph_stop(s,now,4);
 if(s->phase>=PH_STOPPING&&now-s->at>=PH_STOP_MS){s->failure=5;s->phase=PH_FAULT;return -1;}
 switch(s->phase){
 case PH_NEW:if(gate==G_PREPARE&&e->preflight==1&&e->key_ready==1&&e->allocator==1)s->phase=PH_PREPARED;break;
 case PH_PREPARED:if(gate==G_CONFIG&&e->alias==1&&e->route==1)s->phase=PH_CONFIGURED;break;
 case PH_CONFIGURED:if(gate==G_LINK&&e->alias==1&&e->route==1&&e->link==1)s->phase=PH_LINKED;break;
 case PH_LINKED:if(gate==G_RUN&&e->alias==1&&e->route==1&&e->link==1&&e->bound==1){s->phase=PH_RUNNING;s->at=now;}break;
 case PH_RUNNING:if(e->alias!=1||e->route!=1||e->link!=1||e->bound!=1)return ph_stop(s,now,6);if(e->user_done==1&&e->peer_a==1&&e->peer_b==1&&e->drained==1){s->success=1;s->phase=PH_STOPPING;s->at=now;}break;
 case PH_STOPPING:if(fault)s->success=0;if(e->user_closed==1&&e->worker_done==1)s->phase=PH_QUIET;break;
 case PH_QUIET:if(fault)s->success=0;if(gate==G_CLEAN&&e->user_closed==1&&e->worker_done==1&&e->exact_alias==1&&e->restored==1)s->phase=PH_CLEAN;break;
 default:return -1;}return 0;}
/* This permission is only for an exact alias owned by this run, after
 * separately proved quiescence. Restored is checked AFTER removal. */
static inline int ph_remove(const Phase *s,const Evidence *e){return s&&e&&s->phase==PH_QUIET&&e->user_closed==1&&e->worker_done==1&&e->exact_alias==1&&e->route==1;}
#endif
