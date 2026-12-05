#include <assert.h>
#include <stdio.h>
#include <pthread.h>
#include "settle_mail.h"
static RouteMail m;
static void *consumer(void *arg){(void)arg;unsigned op=0;uint64_t owner=0;
 if(!rm_claim(&m,&op,&owner)){assert(op==RM_LIVE&&owner==42);assert(!rm_reply(&m,0,4));}return NULL;
}
int main(void){
 for(unsigned i=0;i<100000;i++){
  RouteMail q={0};assert(sm_settle(&q,0,6,42,4,0)==SM_READY);
  assert(!rm_post(&q,RM_LIVE,42,10));assert(sm_settle(&q,0,6,42,4,1)==SM_WAIT);
  assert(sm_settle(&q,0,6,42,4,0)==SM_CANCELLED);assert(rm_state(&q)==RM_IDLE);
  assert(!rm_post(&q,RM_LIVE,42,10));unsigned op=0;uint64_t owner=0;assert(!rm_claim(&q,&op,&owner));
  assert(sm_settle(&q,0,6,42,4,0)==SM_WAIT);assert(!rm_reply(&q,0,4));
  assert(sm_settle(&q,0,6,42,4,1)==SM_WAIT);assert(sm_settle(&q,0,6,42,4,0)==SM_DISCARDED);
  assert(!rm_post(&q,RM_LIVE,42,10));assert(!rm_claim(&q,&op,&owner));assert(!rm_reply(&q,ESTALE,0));
  assert(sm_settle(&q,0,6,42,4,0)==SM_REJECT);assert(rm_state(&q)==RM_DONE);
  assert(sm_settle(&q,6,6,42,4,0)==SM_REJECT);
  assert(sm_waitable(SB_LIVE|SB_BUSY));assert(!sm_waitable(SB_PIN|SB_BUSY));assert(!sm_waitable(SB_RETIRE));
 }
 for(unsigned i=0;i<2000;i++){
  m=(RouteMail){0};assert(!rm_post(&m,RM_LIVE,42,10));pthread_t t;assert(!pthread_create(&t,NULL,consumer,NULL));
  unsigned r=sm_settle(&m,0,6,42,4,0);assert(r==SM_CANCELLED||r==SM_WAIT||r==SM_DISCARDED);
  assert(!pthread_join(t,NULL));if(rm_state(&m)==RM_DONE)assert(sm_settle(&m,0,6,42,4,0)==SM_DISCARDED);
  assert(rm_state(&m)==RM_IDLE);
 }
 puts("WAKE_MAIL_SETTLE_PASS 100000 state cycles + 2000 concurrent claim races");
}
