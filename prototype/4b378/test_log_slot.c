#include "log_slot.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
typedef struct{unsigned occupied,fault,calls;} Fixture;
static int probe(void *v,unsigned i){
 Fixture *f=v;f->calls++;
 if(i==f->fault)return -1;
 return i<f->occupied?0:1;
}
int main(void){
 for(unsigned n=0;n<=VT_LOG_SLOTS;n++){
  Fixture f={n,999,0};unsigned slot=999;
  int rc=vt_log_slot(&f,probe,&slot);
  assert((rc==0)==(n<VT_LOG_SLOTS));
  if(rc==0){assert(slot==n&&f.calls==n+1);char p[64],e[64];vt_log_name(p,n);snprintf(e,sizeof e,"ux0:data/vt-ui-session-%03u.txt",n);assert(!strcmp(p,e));}
  else assert(f.calls==VT_LOG_SLOTS);
  if(n){f=(Fixture){n,n-1,0};assert(vt_log_slot(&f,probe,&slot)<0&&f.calls==n);}
 }
 puts("LOG_SLOT_PASS 257 occupancy cases, fault refusal, exact paths");
}
