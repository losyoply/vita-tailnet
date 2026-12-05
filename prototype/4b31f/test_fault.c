#include "fault.h"
#include <assert.h>
#include <pthread.h>
#include <stdio.h>
static FaultBook f;
static void *writer(void *p){uint32_t v=(uint32_t)(uintptr_t)p;for(unsigned i=0;i<10000;i++)ft_save(&f,FT_STEP,133,v,v^0x55aa55aa,v+1);return NULL;}
int main(void){
 for(unsigned i=0;i<100;i++){
  f=(FaultBook){0};FaultSlot s;assert(!ft_read(&f,FT_STEP,&s));ft_save(&f,FT_STEP,0,1,2,3);assert(!ft_read(&f,FT_STEP,&s));
  pthread_t a,b;assert(!pthread_create(&a,0,writer,(void*)(uintptr_t)1));assert(!pthread_create(&b,0,writer,(void*)(uintptr_t)2));
  for(unsigned j=0;j<1000;j++)if(ft_read(&f,FT_STEP,&s))assert(s.rc==133&&(s.a==1||s.a==2)&&s.b==(s.a^0x55aa55aa)&&s.c==s.a+1);
  assert(!pthread_join(a,0)&&!pthread_join(b,0));assert(ft_read(&f,FT_STEP,&s));uint32_t v=s.a;
  ft_save(&f,FT_STEP,5,99,99,99);assert(ft_read(&f,FT_STEP,&s)&&s.a==v&&s.rc==133);
 }
 puts("PASS 2 million concurrent fault capture attempts; immutable first complete record");
}
