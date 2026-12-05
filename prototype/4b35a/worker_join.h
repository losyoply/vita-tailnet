#ifndef VT_WORKER_JOIN_H
#define VT_WORKER_JOIN_H
#include <stdint.h>
#include <errno.h>
/* The worker publishes its result before exiting, but only an independent
 * observer can certify actual thread termination and UID deletion. The
 * observer owns the thread UID; the worker must not self-delete. */
enum { WJ_NEW,WJ_LIVE,WJ_EXITING,WJ_JOINED,WJ_FAILED };
typedef struct {uint32_t state;int uid,result;} WorkerJoin;
typedef struct {void *ctx;int (*wait)(void *,int,int *);int (*destroy)(void *,int);} WorkerJoinOps;
static inline unsigned wj_state(const WorkerJoin *j){return __atomic_load_n(&j->state,__ATOMIC_ACQUIRE);}
static inline int wj_begin(WorkerJoin *j,int uid){if(wj_state(j)!=WJ_NEW||uid<=0)return EINVAL;j->uid=uid;__atomic_store_n(&j->state,WJ_LIVE,__ATOMIC_RELEASE);return 0;}
static inline int wj_publish(WorkerJoin *j,int uid,int rc){if(wj_state(j)!=WJ_LIVE||uid!=j->uid)return ESTALE;j->result=rc;__atomic_store_n(&j->state,WJ_EXITING,__ATOMIC_RELEASE);return 0;}
/* One observer, serialized by caller-main-thread admission. Wait callback
 * returns EAGAIN on timeout, zero only on genuine OS thread termination.
 * No delete unless exit status matches. Never recycle an uncertain UID. */
static inline int wj_reap(WorkerJoin *j,const WorkerJoinOps *o){unsigned s=wj_state(j);if(s==WJ_JOINED)return 0;if(s==WJ_NEW||s==WJ_LIVE)return EAGAIN;if(s!=WJ_EXITING||!o||!o->wait||!o->destroy)return ESTALE;int status=0,rc=o->wait(o->ctx,j->uid,&status);if(rc==EAGAIN)return rc;if(rc||status!=j->result||o->destroy(o->ctx,j->uid)){__atomic_store_n(&j->state,WJ_FAILED,__ATOMIC_RELEASE);return EIO;}j->uid=-1;__atomic_store_n(&j->state,WJ_JOINED,__ATOMIC_RELEASE);return 0;}
#endif
