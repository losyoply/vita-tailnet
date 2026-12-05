#include "worker_join.h"
#include <assert.h>
#include <stdio.h>
typedef struct {int ended,wrong,wait_fault,delete_fault,waits,deletes,result;} Fake;
static int wait_end(void *v,int uid,int *rc){Fake *f=v;assert(uid==17);f->waits++;if(f->wait_fault)return EIO;if(!f->ended)return EAGAIN;*rc=f->result+f->wrong;return 0;}
static int destroy(void *v,int uid){Fake *f=v;assert(uid==17&&f->ended);f->deletes++;return f->delete_fault?EIO:0;}
int main(void){for(int i=0;i<100;i++)for(int fault=0;fault<4;fault++){WorkerJoin j={0};Fake f={.result=i%2?0:ESTALE};WorkerJoinOps o={&f,wait_end,destroy};assert(wj_reap(&j,&o)==EAGAIN);assert(!wj_begin(&j,17));assert(wj_begin(&j,18)==EINVAL);assert(wj_publish(&j,18,0)==ESTALE);assert(wj_reap(&j,&o)==EAGAIN&&!f.waits);assert(!wj_publish(&j,17,f.result));assert(wj_reap(&j,&o)==EAGAIN&&!f.deletes);assert(wj_state(&j)==WJ_EXITING);f.ended=1;f.wait_fault=fault==1;f.wrong=fault==2;f.delete_fault=fault==3;int rc=wj_reap(&j,&o);if(!fault){assert(!rc&&wj_state(&j)==WJ_JOINED&&f.deletes==1&&j.uid==-1);assert(!wj_reap(&j,&o)&&f.deletes==1);}else{assert(rc==EIO&&wj_state(&j)==WJ_FAILED&&j.uid==17);assert(f.deletes==(fault==3));assert(wj_reap(&j,&o)==ESTALE);}}puts("JOIN_PASS 400 lifecycle cases: no early delete, status mismatch quarantine, single reap");return 0;}
