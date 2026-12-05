#ifndef VT_ABORT_RUNTIME_H
#define VT_ABORT_RUNTIME_H
#include "abort-ownership.h"
/* All functions called under the adapter's lock. An abort can miss a
 * call between registration and syscall entry: repeat while the exact
 * incarnation is still in flight. Never treat abort success as return. */
typedef struct {AORegistry reg;uint32_t session;int gate;unsigned cancelled,cursor,poison;} ARState;
static inline int ar_empty(const ARState *s){if(s->poison)return 0;for(unsigned i=0;i<AO_CAP;i++)if(s->reg.e[i].active)return 0;return 1;}
static inline int ar_publish(ARState *s){if(!ar_empty(s)||s->session||s->reg.generation==UINT32_MAX)return 0;s->cancelled=0;return ao_epoch(&s->reg,s->reg.generation+1);}
static inline int ar_arm(ARState *s,uint32_t session,int gate){if(!session||gate<0||s->session||!s->reg.generation||!ar_empty(s))return 0;s->session=session;s->gate=gate;s->cancelled=s->cursor=0;return 1;}
static inline void ar_disarm(ARState *s,uint32_t session){if(s->session==session)s->session=0;}
static inline AOTicket ar_lookup(ARState *s,unsigned kind,int id){for(unsigned i=0;i<AO_CAP;i++){AOEntry *e=&s->reg.e[i];if(e->active&&e->t.kind==kind&&e->t.id==id)return e->t;}return (AOTicket){0};}
static inline AOTicket ar_next_abort(ARState *s,uint32_t session,int gate){if(!session||session!=s->session||gate<0||gate<s->gate)return (AOTicket){0};s->cancelled=1;for(unsigned j=0;j<AO_CAP;j++){unsigned i=(s->cursor+j)%AO_CAP;AOEntry *e=&s->reg.e[i];if(e->active&&(e->t.kind==AO_SOCKET||e->t.kind==AO_EPOLL)&&ao_pin_abort(&s->reg,e->t,s->reg.generation)){s->cursor=(i+1)%AO_CAP;return e->t;}}return (AOTicket){0};}
static inline int ar_begin(ARState *s,AOTicket t){return !s->cancelled&&!s->poison&&ao_begin_shared(&s->reg,t);}
#endif
