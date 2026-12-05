#include "mail.h"
#include <assert.h>
#include <stdio.h>
#include <pthread.h>
#include <sched.h>
static RouteMail m;static const unsigned N=100000;
static void *consumer(void *p){(void)p;for(unsigned j=1;j<=N;j++){unsigned op=0;uint64_t owner=0;int rc;while((rc=rm_claim(&m,&op,&owner))==EAGAIN)sched_yield();assert(!rc&&op==1+j%3&&owner==j);assert(!rm_reply(&m,0,j));}return NULL;}
int main(void){pthread_t t;assert(!pthread_create(&t,NULL,consumer,NULL));for(unsigned j=1;j<=N;j++){assert(!rm_post(&m,1+j%3,j,j));unsigned idx=0;int rc;while((rc=rm_take(&m,j,&idx))==EAGAIN)sched_yield();assert(!rc&&idx==j);}assert(!pthread_join(t,NULL));for(unsigned i=0;i<100;i++){RouteMail q={0};unsigned op=0,idx=0;uint64_t owner=0;assert(rm_claim(&q,&op,&owner)==EAGAIN);assert(!rm_post(&q,RM_LIVE,1,5));assert(rm_post(&q,RM_LIVE,1,5)==EINVAL);assert(!rm_claim(&q,&op,&owner)&&op==RM_LIVE&&owner==1);assert(rm_claim(&q,&op,&owner)==EAGAIN);assert(rm_take(&q,5+RM_LIMIT,&idx)==ETIMEDOUT&&rm_state(&q)==RM_DEAD&&!idx);assert(rm_reply(&q,0,3)==ESTALE);assert(rm_post(&q,RM_CAPTURE,1,6)==EINVAL);q=(RouteMail){0};assert(!rm_post(&q,RM_CAPTURE,1,5)&&!rm_claim(&q,&op,&owner)&&!rm_reply(&q,EAGAIN,9));assert(rm_take(&q,5,&idx)==EIO&&!idx);q=(RouteMail){0};assert(!rm_post(&q,RM_RESTORE,1,5));assert(rm_take(&q,4,&idx)==ETIMEDOUT&&rm_claim(&q,&op,&owner)==ESTALE);q=(RouteMail){0};assert(!rm_post(&q,RM_LIVE,1,5)&&!rm_claim(&q,&op,&owner)&&!rm_reply(&q,0,7));assert(rm_take(&q,5+RM_LIMIT,&idx)==ETIMEDOUT&&!idx);}
 puts("PASS 100000 concurrent route request/reply transfers and 100 timeout/replay/failure trials");return 0;}
