#ifndef VT41_ROUTE_MAIL_H
#define VT41_ROUTE_MAIL_H
#include <stdint.h>
#include <errno.h>
/* Single trusted worker producer, single pinned caller consumer. Release/
 * acquire publication; no reuse after timeout, even if a query was in flight.
 * No user-supplied route opcode, address, owner or result in this mailbox. */
enum { RM_IDLE,RM_POSTED,RM_BUSY,RM_DONE,RM_DEAD };
enum { RM_CAPTURE=1,RM_LIVE=2,RM_RESTORE=3,RM_LIMIT=2000 };
typedef struct {unsigned state,op,idx;int rc;uint64_t owner,at;} RouteMail;
static inline unsigned rm_state(const RouteMail *m){return __atomic_load_n(&m->state,__ATOMIC_ACQUIRE);}
static inline int rm_post(RouteMail *m,unsigned op,uint64_t owner,uint64_t now){if(rm_state(m)!=RM_IDLE||!owner||op<RM_CAPTURE||op>RM_RESTORE)return EINVAL;m->op=op;m->owner=owner;m->at=now;m->idx=0;m->rc=0;__atomic_store_n(&m->state,RM_POSTED,__ATOMIC_RELEASE);return 0;}
static inline int rm_claim(RouteMail *m,unsigned *op,uint64_t *owner){unsigned expected=RM_POSTED;if(!__atomic_compare_exchange_n(&m->state,&expected,RM_BUSY,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return expected==RM_DEAD?ESTALE:EAGAIN;*op=m->op;*owner=m->owner;return 0;}
static inline int rm_reply(RouteMail *m,int rc,unsigned idx){if(rm_state(m)!=RM_BUSY)return ESTALE;m->rc=rc==EAGAIN?EIO:rc;m->idx=rc?0:idx;unsigned expected=RM_BUSY;return __atomic_compare_exchange_n(&m->state,&expected,RM_DONE,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE)?0:ESTALE;}
static inline int rm_take(RouteMail *m,uint64_t now,unsigned *idx){*idx=0;unsigned s=rm_state(m);if(s==RM_DEAD)return ESTALE;if(s!=RM_POSTED&&s!=RM_BUSY&&s!=RM_DONE)return EINVAL;if(now<m->at||now-m->at>=RM_LIMIT){__atomic_store_n(&m->state,RM_DEAD,__ATOMIC_RELEASE);return ETIMEDOUT;}if(s!=RM_DONE)return EAGAIN;int rc=m->rc;*idx=m->idx;__atomic_store_n(&m->state,RM_IDLE,__ATOMIC_RELEASE);return rc;}
#endif
