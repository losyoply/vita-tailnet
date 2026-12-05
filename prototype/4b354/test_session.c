#include "session.h"
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
typedef struct {VSession *s;unsigned id;atomic_uint *wins;} Contest;
static void *compete(void *v){Contest *c=v;int rc=vs_claim(c->s,c->id,1);if(!rc)atomic_fetch_add(c->wins,1);else assert(rc==EBUSY);return NULL;}
int main(void){unsigned total=0;for(unsigned p=0;p<=VS_ALL;p++)for(int bad=0;bad<2;bad++){VSession s={0};assert(vs_claim(&s,0,1)==EINVAL);assert(vs_claim(&s,1,0)==EINVAL);assert(!vs_claim(&s,10,1));assert(vs_claim(&s,11,1)==EBUSY);assert(!vs_active(&s));assert(vs_active(&s)==ESTALE);assert(!vs_retiring(&s));assert(vs_finish(&s,11,p,bad)==ESTALE);assert(!vs_finish(&s,10,p,bad));assert(vs_state(&s)==(bad?VS_QUARANTINED:p==VS_ALL?VS_REUSABLE:VS_RETAINED));if(!bad&&p==VS_ALL){assert(!vs_claim(&s,20,2));assert(!vs_retiring(&s));assert(!vs_finish(&s,20,0,1));}else assert(vs_claim(&s,20,2)==EBUSY);total++;}for(unsigned t=0;t<100;t++){VSession s={0};pthread_t threads[8];Contest c[8];atomic_uint wins=0;for(unsigned i=0;i<8;i++){c[i]=(Contest){&s,i+1,&wins};assert(!pthread_create(&threads[i],NULL,compete,&c[i]));}for(unsigned i=0;i<8;i++)assert(!pthread_join(threads[i],NULL));assert(atomic_load(&wins)==1&&vs_state(&s)==VS_STARTING);assert(!vs_retiring(&s));assert(!vs_finish(&s,s.owner,VS_ALL,0));assert(vs_claim(&s,s.owner,2)==ESTALE&&vs_state(&s)==VS_QUARANTINED);}printf("SESSION_PASS: %u cleanup-proof combinations, 100 concurrent admission rounds, same-owner rejection\n",total);return 0;}
