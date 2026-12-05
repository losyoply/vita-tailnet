#ifndef VT_MAILBOX_FAIR_H
#define VT_MAILBOX_FAIR_H
/* One authorized syscall producer and one native worker. Advisory only:
 * never substitutes for the ownership lock or epoch proof. After a
 * collision, let the producer retry; if it disappears, resume after a
 * bounded five worker intervals. The worker alone owns consecutive. */
typedef struct {unsigned pending,consecutive;} MailboxFair;
static inline void mf_collision(MailboxFair *m){__atomic_store_n(&m->pending,1,__ATOMIC_RELEASE);}
static inline void mf_acquired(MailboxFair *m){__atomic_store_n(&m->pending,0,__ATOMIC_RELEASE);}
static inline int mf_skip(MailboxFair *m){if(!__atomic_load_n(&m->pending,__ATOMIC_ACQUIRE)){m->consecutive=0;return 0;}if(m->consecutive<5){m->consecutive++;return 1;}m->consecutive=0;return 0;}
#endif
