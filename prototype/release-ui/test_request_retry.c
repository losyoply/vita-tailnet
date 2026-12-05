#include "request-retry.h"
#include "../release-service/managed83.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 for(unsigned i=1;i<=10000;i++){
  uint64_t start=1000000ull;CtClient c={.client=i,.instance=42,.request=2};
  UiSelection sel={.magic={'V','T','S','1'}};uint8_t key[32]={1};assert(ui_selection_toggle(&sel,key));
  Managed83 s={.instance=42,.client=i,.ack=1,.wanted=1,.started=1,.phase=UI_ON,.selection=sel};
  CtRequest q={.seq=2,.client=i,.instance=42,.issued=start,.op=CT_STOP,.selected=sel};ct_request_seal(&q);
  assert(cr_action(start+500000,start,start,1)==CR_WAIT);
  assert(cr_action(start+1000000,start,start,1)==CR_REPEAT);
  assert(cr_renew(&q,&c,start+4000000));assert(m83_request(&s,&q,start+4000001,0,0)&&!s.wanted);
  assert(cr_renew(&q,&c,start+5000000));assert(!m83_request(&s,&q,start+5000001,0,0));
  c.instance=43;assert(!cr_renew(&q,&c,start+6000000));
  assert(cr_action(start+20000000,start,start+19000000,1)==CR_CHALLENGE);
  assert(cr_action(start-1,start,start,1)==CR_CHALLENGE);
  uint64_t outage=cr_outage(0,start,0);
  assert(!cr_unresponsive(outage,start+19999999));
  assert(cr_outage(outage,start+20000000,0)==outage);
  assert(cr_unresponsive(outage,start+20000000));
  assert(!cr_outage(outage,start+21000000,1));
  assert(cr_outage(outage,start-1,0)==start-1);
 }
 puts("REQUEST_RETRY_PASS 10000 transactions: delayed ACK, duplicate, new instance, deadline");
}
