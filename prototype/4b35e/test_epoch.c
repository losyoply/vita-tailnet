#include "epoch_gate.h"
#include <pthread.h>
#include <stdatomic.h>
#include <assert.h>
#include <sched.h>
#include <stdio.h>
typedef struct {RetireGate gate;atomic_int captured,go,done;uint32_t epoch;} Race;
static void *stale(void *v){Race *r=v;uint32_t e=rg_epoch(&r->gate);atomic_store(&r->captured,1);while(!atomic_load(&r->go))sched_yield();assert(!rg_enter_at(&r->gate,e));assert(!rg_leave_at(&r->gate,e));atomic_store(&r->done,1);return NULL;}
int main(void){RetireGate g={0};for(uint32_t e=0;e<UINT16_MAX;e++){assert(rg_epoch(&g)==e);assert(rg_enter_at(&g,e));assert(rg_enter(&g));rg_seal(&g);assert(!rg_reopen(&g,e));assert(!rg_enter_at(&g,e));assert(rg_leave_at(&g,e));assert(!rg_reopen(&g,e));assert(rg_leave_at(&g,e));assert(rg_drained(&g));assert(!rg_leave_at(&g,e));assert(rg_reopen(&g,e));assert(!rg_enter_at(&g,e));assert(!rg_leave_at(&g,e));}rg_seal(&g);assert(!rg_reopen(&g,UINT16_MAX));assert(rg_drained(&g));
 for(unsigned i=0;i<200;i++){Race r={0};pthread_t t;assert(!pthread_create(&t,NULL,stale,&r));while(!atomic_load(&r.captured))sched_yield();rg_seal(&r.gate);assert(rg_drained(&r.gate));assert(rg_reopen(&r.gate,0));assert(rg_enter_at(&r.gate,1));atomic_store(&r.go,1);while(!atomic_load(&r.done))sched_yield();assert(rg_word(&r.gate)==((1u<<RG_SHIFT)|1));rg_seal(&r.gate);assert(!rg_drained(&r.gate));assert(rg_leave_at(&r.gate,1));assert(rg_drained(&r.gate));assert(!pthread_join(t,NULL));}
 puts("EPOCH_PASS 65535 generations and 200 delayed admission/release races; no wrap or premature reopen");return 0;}
