#include "abort-runtime.h"
#include <assert.h>
#include <stdio.h>
int main(void){ARState s={0};for(unsigned i=1;i<=100000;i++){
 assert(ar_publish(&s));assert(ar_arm(&s,i,10));AOTicket a=ao_add(&s.reg,AO_SOCKET,7),b=ao_add(&s.reg,AO_EPOLL,9),d=ao_add(&s.reg,AO_RESOLVER,11);assert(a.serial&&b.serial&&d.serial);
 assert(ar_begin(&s,a)&&ar_begin(&s,a)&&ar_begin(&s,b)&&ar_begin(&s,d));assert(!ar_next_abort(&s,i+1,10).serial);assert(!ar_next_abort(&s,i,9).serial);assert(!ar_next_abort(&s,i,-1).serial);
 AOTicket x=ar_next_abort(&s,i,10);assert(ao_same(x,a));assert(!ar_begin(&s,a)&&!ar_begin(&s,b));assert(!ao_begin_close(&s.reg,a));assert(ao_unpin(&s.reg,a));
 /* First abort could race syscall entry. Revisit without assuming return. */
 x=ar_next_abort(&s,i,11);assert(ao_same(x,b));assert(ao_unpin(&s.reg,b));x=ar_next_abort(&s,i,11);assert(ao_same(x,a));assert(ao_return(&s.reg,a));assert(!ao_begin_close(&s.reg,a));assert(ao_return(&s.reg,a));assert(!ao_begin_close(&s.reg,a));assert(ao_unpin(&s.reg,a));
 assert(ao_begin_close(&s.reg,a)&&ao_closed(&s.reg,a,1));assert(!ao_pin_abort(&s.reg,a,s.reg.generation));assert(ao_return(&s.reg,b)&&ao_begin_close(&s.reg,b)&&ao_closed(&s.reg,b,1));assert(!ar_next_abort(&s,i,11).serial);ar_disarm(&s,i);assert(!ar_publish(&s));assert(ao_return(&s.reg,d)&&ao_begin_close(&s.reg,d)&&ao_closed(&s.reg,d,1));assert(ar_empty(&s));
 }puts("ABORT_RUNTIME_PASS 100000 concurrent RX/TX, missed abort, wake, resolver and generation sequences");}
