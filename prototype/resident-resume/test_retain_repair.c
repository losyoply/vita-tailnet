#include <assert.h>
#include <stdio.h>
#include "retain_repair.h"
typedef struct { unsigned live,iface,r[5],enable,adds[5],fail_add,drop_lease; } Fake;
static int lease(void *p){return ((Fake*)p)->live;}
static unsigned iface(void *p){return ((Fake*)p)->iface;}
static unsigned route(void *p,unsigned i){return ((Fake*)p)->r[i];}
static int enable(void *p){Fake *f=p;f->enable++;f->iface=RP_EXACT;if(f->drop_lease)f->live=0;return 1;}
static int add(void *p,unsigned i){Fake *f=p;f->adds[i]++;if(f->fail_add)return 0;f->r[i]=RP_EXACT;return 1;}
int main(void){
 for(unsigned k=0;k<100000;k++){
  Fake f={.live=1,.iface=RP_EXACT,.r={RP_EXACT,RP_EXACT,RP_EXACT,RP_EXACT,RP_EXACT}};
  RetainRepair o={&f,lease,iface,route,enable,add};
  assert(rp_reconcile(&o,5)==RP_RETAINED&&!f.enable&&!f.adds[0]);
  f.iface=RP_MISSING;f.r[2]=RP_MISSING;assert(rp_reconcile(&o,5)==RP_REPAIRED&&f.enable==1&&f.adds[2]==1&&!f.adds[0]);
  assert(rp_reconcile(&o,5)==RP_RETAINED&&f.enable==1&&f.adds[2]==1);
  f.r[1]=RP_MISSING;f.r[4]=RP_UNKNOWN;assert(rp_reconcile(&o,5)==RP_FAILED&&!f.adds[1]);
  f.r[4]=RP_EXACT;f.iface=RP_MISSING;f.drop_lease=1;assert(rp_reconcile(&o,5)==RP_FAILED&&f.enable==2&&!f.adds[1]);
  f.live=1;f.fail_add=1;assert(rp_reconcile(&o,5)==RP_FAILED&&f.adds[1]==1);
 }
 puts("RETAIN_REPAIR_PASS 100000 sequences: no-op, selective repair, unknown/expired lease refused");
}
