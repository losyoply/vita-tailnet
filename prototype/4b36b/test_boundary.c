#include "resident_boundary.h"
#include <assert.h>
#include <stdio.h>
typedef struct {unsigned calls,mode,guards;uint32_t k;} F;
static int live(void *v){F *f=v;return ++f->guards!=2||f->mode!=4;}
static uint32_t kicks(void *v){return ((F *)v)->k;}
static int take(void *v){F *f=v;f->calls++;if(f->mode==1)return 1;if(f->mode==2)return -1;if(f->mode==3&&f->calls==1){f->k++;return 0;}return f->calls<=3?1:0;}
int main(void){
 for(unsigned i=0;i<32;i++){
  VSession s={.state=VS_RETAINED,.proof=VS_ALL^(VS_NATIVE_DRAIN|VS_WORKER_END)};
  WorkerJoin j={.state=WJ_JOINED,.uid=-1};
  int x=rb_publish(&s,&j,i&1,i&2,i&4,i&8,i&16);
  assert((x==0)==(i==15));assert(rb_reusable(&s,&j)==(i==15));assert(!(s.proof&VS_NATIVE_DRAIN));
 }
 for(unsigned i=0;i<5;i++){
  F f={.mode=i,.k=7};RBFlushOps o={&f,live,kicks,take};unsigned n=99;
  int x=rb_flush(&o,&n);
  assert((x==0)==(i==0||i==3));assert(f.calls<=32);
  if(i==0)assert(n==3&&f.calls==4);
  if(i==1)assert(x==EBUSY&&n==32);
  if(i==2)assert(x==EIO);
  if(i==3)assert(n==2&&f.calls==4);
  if(i==4)assert(x==ESTALE&&f.calls==1);
 }
 puts("RESIDENT_BOUNDARY_PASS 32 proof combinations, bounded live TX discard, wake race, faults; no RX drain claim");
}
