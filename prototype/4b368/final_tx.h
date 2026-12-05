#ifndef VT_FINAL_TX_H
#define VT_FINAL_TX_H
#include <stdint.h>
#include <errno.h>
#include "../4b35c/tx_wake.h"
/* An explicit one-shot dequeue after the helper freezes, while the
 * original live route, owner and worker remain valid. Never poll the
 * driver after down. Empty TX is not an RX completion barrier. */
typedef struct {unsigned attempted,empty,late,changed,fault;} FinalTx;
typedef struct {void *ctx;int (*live)(void *);uint32_t (*kicks)(void *);int (*dequeue)(void *);} FinalTxOps;
static inline int ft_check(FinalTx *f,TxWake *w,const FinalTxOps *o){
 if(!f||!w||!o||!o->live||!o->kicks||!o->dequeue)return EINVAL;
 if(f->attempted)return ESTALE;
 f->attempted=1;
 uint32_t before=o->kicks(o->ctx);
 if(!o->live(o->ctx)||!tw_observed_empty(w,before)){f->fault=1;return ESTALE;}
 w->pending=1;
 if(tw_begin(w,before)!=TW_PULL){f->fault=1;return ESTALE;}
 int rc=o->dequeue(o->ctx);
 uint32_t after=o->kicks(o->ctx);
 if(tw_end(w,after,rc)==TW_FAIL){f->fault=1;return EIO;}
 f->late=rc!=0;f->changed=before!=after;
 if(f->late||f->changed||!o->live(o->ctx)||!tw_observed_empty(w,o->kicks(o->ctx))){f->fault=1;return ESTALE;}
 f->empty=1;return 0;
}
#endif
