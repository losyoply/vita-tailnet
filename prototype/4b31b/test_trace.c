#include "trace.h"
#include "fresh.h"
#include <assert.h>
#include <stdio.h>
typedef struct {unsigned writes,fail_at,complete;uint32_t n,first,last,min,max;} Sink;
static int write_cb(void *ctx,const char *k,uint32_t v){Sink *s=ctx;s->writes++;if(!strcmp(k,"sample_n"))s->n=v;if(!strcmp(k,"sample_first"))s->first=v;if(!strcmp(k,"sample_last"))s->last=v;if(!strcmp(k,"sample_min"))s->min=v;if(!strcmp(k,"sample_max"))s->max=v;if(!strcmp(k,"trace_complete"))s->complete=v;return s->writes!=s->fail_at;}
int main(void){
 for(unsigned j=0;j<100;j++){
  Trace t={0};Sink s={0};for(unsigned i=0;i<10000;i++)assert(trace_add(&t,"sample",i%137));
  assert(!s.writes&&t.used==1);assert(trace_flush(&t,write_cb,&s));assert(s.writes==8&&s.complete==1&&s.n==10000&&s.first==0&&s.last==9999%137&&s.min==0&&s.max==136);
  assert(!trace_add(&t,"sample",1)&&!trace_flush(&t,write_cb,&s));
  t=(Trace){0};s=(Sink){.fail_at=4};assert(trace_add(&t,"sample",1));assert(!trace_flush(&t,write_cb,&s)&&!s.complete);
  t=(Trace){0};s=(Sink){0};for(unsigned i=0;i<TRACE_KEYS;i++){char b[16];snprintf(b,sizeof b,"key%u",i);assert(trace_add(&t,b,i));}assert(!trace_add(&t,"overflow",1)&&t.fault);assert(!trace_flush(&t,write_cb,&s)&&!s.complete);
  t=(Trace){0};assert(trace_add(&t,"sample",1));t.rows[0].count=UINT32_MAX;assert(!trace_add(&t,"sample",2)&&t.fault);
 }
 uint32_t age;
 for(unsigned i=0;i<1000;i++){assert(fr_reason(1,0,100,100+i,&age)==(i>50?FR_AGE:0)&&age==i);assert(fr_refresh(1,100,100+i)==(i>10));}
 assert(fr_reason(0,133,100,99,&age)==(FR_INVALID|FR_PIN|FR_CLOCK|FR_AGE));assert(fr_refresh(1,100,99));
 puts("PASS 1,000,000 buffered samples, overflow/write failure guards, 1000 timing boundary cases");
 return 0;
}
