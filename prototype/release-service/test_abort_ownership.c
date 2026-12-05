#include "abort-ownership.h"
#include <assert.h>
#include <stdio.h>
int main(void){AORegistry r={0};assert(ao_epoch(&r,1));for(unsigned g=1;g<=100000;g++){
 AOTicket a=ao_add(&r,AO_SOCKET,7);assert(a.serial&&a.generation==g);assert(!ao_add(&r,AO_SOCKET,7).serial);
 assert(ao_begin(&r,a));assert(!ao_begin(&r,a));assert(!ao_pin_abort(&r,a,g+1));assert(ao_pin_abort(&r,a,g));
 assert(!ao_begin_close(&r,a));assert(!ao_epoch(&r,g+1));assert(ao_return(&r,a));assert(!ao_begin_close(&r,a));assert(!ao_begin(&r,a));
 assert(ao_unpin(&r,a));assert(ao_begin_close(&r,a));assert(!ao_pin_abort(&r,a,g));assert(!ao_closed(&r,a,0));assert(!ao_add(&r,AO_SOCKET,7).serial);assert(ao_closed(&r,a,1));
 AOTicket b=ao_add(&r,AO_SOCKET,7);assert(b.serial!=a.serial);assert(!ao_pin_abort(&r,a,g));assert(!ao_begin_close(&r,a));assert(ao_begin_close(&r,b));assert(ao_closed(&r,b,1));assert(ao_epoch(&r,g+1));
 }puts("ABORT_OWNERSHIP_PASS 100000 close/cancel/reuse/epoch sequences");}
