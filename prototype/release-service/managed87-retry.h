#ifndef VT_MANAGED87_RETRY_H
#define VT_MANAGED87_RETRY_H
/* Distinguish a failed data transfer from safe retirement. A fault does
 * not change the user's desired state. All proofs are independent. */
enum { M87_BLOCK=0,M87_IDLE=1,M87_RETRY=2 };
static inline unsigned m87_decide(unsigned wanted,unsigned retired,unsigned routes,unsigned alias,unsigned same_epoch,unsigned transport_gone){if(!retired||!routes||!alias||!same_epoch||!transport_gone)return M87_BLOCK;return wanted?M87_RETRY:M87_IDLE;}
#endif
