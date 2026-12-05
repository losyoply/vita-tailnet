#ifndef VT_RETIRE_MAIL_H
#define VT_RETIRE_MAIL_H
#include "mail.h"
/* The active mailbox may be dead after a timeout. Never reset it to
 * recover: a late completion must still target its original mailbox.
 * Retirement is a separate one-shot read-only request. */
typedef struct { RouteMail live,retire; } RetireMail;
static inline RouteMail *rt_select(RetireMail *m,int stopping,int quiet){
 if(quiet)return stopping?&m->retire:0;
 return stopping?0:&m->live;
}
static inline int rt_post(RetireMail *m,unsigned op,uint64_t owner,uint64_t now,int stopping,int quiet){
 RouteMail *q=rt_select(m,stopping,quiet);
 if(!q||(op==RM_RESTORE)!=quiet)return EACCES;
 return rm_post(q,op,owner,now);
}
static inline int rt_drained(const RetireMail *m){
 return rm_state(&m->live)==RM_IDLE&&rm_state(&m->retire)==RM_IDLE;
}
#endif
