#ifndef VT41_TRACE_H
#define VT41_TRACE_H
#include <stdint.h>
#include <string.h>
/* Single native worker only. Bounded summary, never allocates or performs
 * disk I/O during a packet operation. Preserve counts and first/last/
 * extrema for every distinct static event label; fail closed on overflow. */
enum { TRACE_KEYS=64,TRACE_LABEL=31 };
typedef struct {char key[TRACE_LABEL+1];uint32_t count,first,last,min,max;} TraceRow;
typedef struct {TraceRow rows[TRACE_KEYS];unsigned used,fault,sealed;} Trace;
static inline int trace_add(Trace *t,const char *key,uint32_t v){
 if(!t||t->fault||t->sealed||!key)return 0;
 unsigned n=0;while(n<=TRACE_LABEL&&key[n])n++;
 if(!n||n>TRACE_LABEL){t->fault=1;return 0;}
 for(unsigned i=0;i<t->used;i++){
  TraceRow *r=&t->rows[i];if(strcmp(r->key,key))continue;
  if(r->count==UINT32_MAX){t->fault=1;return 0;}
  r->count++;r->last=v;if(v<r->min)r->min=v;if(v>r->max)r->max=v;return 1;
 }
 if(t->used>=TRACE_KEYS){t->fault=1;return 0;}
 TraceRow *r=&t->rows[t->used++];memcpy(r->key,key,n+1);r->count=1;r->first=r->last=r->min=r->max=v;return 1;
}
typedef int (*TraceWrite)(void *,const char *,uint32_t);
static inline int trace_flush(Trace *t,TraceWrite write,void *ctx){
 if(!t||!write||t->sealed)return 0;
 t->sealed=1;int ok=write(ctx,"trace_rows",t->used)&&write(ctx,"trace_fault",t->fault);
 const char *suffix[]={"_n","_first","_last","_min","_max"};
 for(unsigned i=0;i<t->used;i++){
  TraceRow *r=&t->rows[i];char key[TRACE_LABEL+8];size_t n=strlen(r->key);memcpy(key,r->key,n);
  uint32_t vals[]={r->count,r->first,r->last,r->min,r->max};
  for(unsigned j=0;j<5;j++){size_t z=0;do{key[n+z]=suffix[j][z];}while(suffix[j][z++]);if(!write(ctx,key,vals[j]))ok=0;}
 }
 return write(ctx,"trace_complete",ok&&!t->fault)&&ok&&!t->fault;
}
#endif
