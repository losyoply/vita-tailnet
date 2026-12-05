#include <assert.h>
#include <stdio.h>
#include "transport_epoch.h"
int main(void){
 for(unsigned n=0;n<100000;n++){
  TxEpoch s={0};assert(txe_add(&s,1,9));assert(txe_publish(&s,1,0));
  /* Pre-initialization CPU-only worker is never a network owner. */
  assert(txe_admit(&s,9,0,0)==IO_DENY);
  assert(txe_add(&s,1,2));assert(txe_add(&s,1,3));
  assert(txe_admit(&s,2,0,0)==IO_ALLOW); /* marks even an in-flight call */
  assert(txe_admit(&s,2,-EAGAIN,0)==IO_WAIT);
  assert(txe_admit(&s,2,6,0)==IO_DENY);
  assert(txe_admit(&s,2,6,1)==IO_ALLOW); /* old cleanup before switch */
  assert(!txe_publish(&s,1,6));assert(!txe_publish(&s,3,6));
  txe_deleted(&s,2);assert(txe_publish(&s,1,6));
  assert(txe_admit(&s,3,6,0)==IO_DENY);assert(txe_admit(&s,3,6,1)==IO_DENY);
  assert(!txe_add(&s,3,4));assert(txe_add(&s,1,4));
  assert(txe_admit(&s,1,6,0)==IO_ALLOW);assert(txe_admit(&s,4,6,0)==IO_ALLOW);
  assert(txe_admit(&s,4,10,0)==IO_DENY);assert(!txe_publish(&s,1,10));
  txe_deleted(&s,4);assert(txe_publish(&s,1,6)); /* same-wake Wi-Fi retry */
  assert(!txe_publish(&s,1,0));assert(txe_admit(&s,1,-EAGAIN,0)==IO_WAIT);
  assert(txe_admit(&s,1,10,0)==IO_DENY);assert(txe_publish(&s,1,10));
  assert(txe_admit(&s,999,10,1)==IO_DENY);
 }
 puts("TRANSPORT_EPOCH_PASS 100000 sequences; stale worker fenced, active IO blocks switch");
}
