#ifndef VT_REQUEST_RETRY_H
#define VT_REQUEST_RETRY_H
#include "control.h"
enum { CR_WAIT, CR_REPEAT, CR_CHALLENGE };
/* Repeated probes must not reset the visible outage deadline. */
static inline uint64_t cr_outage(uint64_t since,uint64_t now,unsigned verified){return verified?0:(!since||now<since?now:since);}
static inline unsigned cr_unresponsive(uint64_t since,uint64_t now){return since&&now>=since&&now-since>=20000000ull;}
/* A UI command is a transaction, not a prediction of VPN state.
 * Renew the exact sequence only within a bounded interval. Never
 * replay an operation into a newly challenged service instance. */
static inline unsigned cr_action(uint64_t now,uint64_t began,uint64_t sent,unsigned pending){
 if(!began||!sent||now<began||now<sent)return CR_CHALLENGE;
 if(pending&&now-began<20000000ull)return now-sent>=1000000ull?CR_REPEAT:CR_WAIT;
 return now-sent>=4000000ull||pending?CR_CHALLENGE:CR_WAIT;
}
static inline int cr_renew(CtRequest *q,const CtClient *c,uint64_t now){
 if(!ct_request_valid(q)||!c->client||q->client!=c->client||q->seq!=c->request||
    (q->op!=CT_PROBE&&(!c->instance||q->instance!=c->instance))||now<=q->issued)return 0;
 q->issued=now;ct_request_seal(q);return 1;
}
#endif
