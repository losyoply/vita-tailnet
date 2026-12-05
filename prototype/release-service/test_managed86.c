#include "managed86-lease.h"
#include <assert.h>
#include <stdio.h>
int main(void){M86Lease l={.serial=1};assert(m86_touch(&l,9,1,1));for(uint32_t i=1;i<=100000;i++){uint64_t now=100ull*i;assert(m86_touch(&l,9,i,now));assert(!m86_touch(&l,8,i,now));assert(!m86_next(&l,9,i,now,1));l.retired=1;assert(!m86_next(&l,9,i,now,0));assert(m86_next(&l,9,i,now,1));assert(!m86_touch(&l,9,i,now));assert(!m86_next(&l,9,i,now,1));assert(m86_live(&l,now));}assert(!m86_live(&l,l.last+60000001ull));puts("MANAGED86_LEASE_PASS 100000 distinct retire/rearm cycles and owner watchdog");}
