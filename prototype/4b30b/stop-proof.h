#ifndef VT41_STOP_PROOF_H
#define VT41_STOP_PROOF_H
#include <errno.h>
/* Serialized native worker only. A stop request is irreversible. Only a
 * definite IPC close success authorizes destroying the crypto context. */
typedef struct {unsigned requested,closed,crypto_cleared;int failure;} VNStop;
typedef int (*VNClose)(void);
typedef void (*VNClear)(void);
static inline int vns_stop(VNStop *s,VNClose close,VNClear clear){s->requested=1;if(s->failure)return s->failure;if(s->crypto_cleared)return 0;int rc=close();if(rc){if(rc!=EBUSY)s->failure=rc;return rc;}s->closed=1;clear();s->crypto_cleared=1;return 0;}
static inline int vns_quiesced(const VNStop *s){return s->requested&&s->closed&&s->crypto_cleared;}
/* Future launcher must establish these separate facts; no alias deletion
 * is implemented here. Never treat a timeout or foreign alias as proof. */
static inline int vns_remove_ok(const VNStop *s,int user_closed,int worker_done,int exact_alias,int route_owned){return vns_quiesced(s)&&user_closed==1&&worker_done==1&&exact_alias==1&&route_owned==1;}
#endif
