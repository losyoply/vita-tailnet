#include "drain42.h"
#include <assert.h>
#include <stdio.h>
static void change(V42Snapshot *s,unsigned lane,unsigned field){
 switch(field){case 0:s->rx[lane]++;break;case 1:s->tx[lane]++;break;case 2:s->offered[lane]++;break;case 3:s->injected[lane]++;break;case 4:s->dropped[lane]++;break;case 5:s->rejected++;break;default:s->policy_drops++;}
}
int main(void){
 unsigned cases=0;
 for(unsigned n=1;n<=5;n++)for(unsigned i=0;i<n;i++)for(unsigned k=0;k<7;k++){
  V42Snapshot v={.count=n,.empty=1};Drain42 d;
  d42_begin(&d,0);for(unsigned t=0;t<=200;t+=50)assert(d42_poll(&d,t,1,1,&v)==D42_WAIT);
  change(&v,i,k);assert(d42_poll(&d,250,1,1,&v)==D42_WAIT);
  for(unsigned t=300;t<500;t+=50)assert(d42_poll(&d,t,1,1,&v)==D42_WAIT);
  assert(d42_poll(&d,500,1,1,&v)==D42_READY);
  Drain42 saved=d;assert(d42_commit(&saved,501,1,1,&v)==D42_READY);
  change(&v,i,k);assert(d42_commit(&d,501,1,1,&v)==D42_FAIL);cases++;
 }
 printf("DRAIN42_PASS %u cases all lanes and drop/deny counters; late changes rejected\n",cases);
}
