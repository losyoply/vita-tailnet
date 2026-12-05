#include "fault.h"
#include <psp2kern/io/fcntl.h>
#include <string.h>
static FaultBook book;
static unsigned route_state,route_count;
static uint32_t route_words[8][21];
void ft_route_capture(const void *p,unsigned n,unsigned size){
 if(!p||!n||n>8||size!=sizeof route_words[0])return;
 unsigned z=0;if(!__atomic_compare_exchange_n(&route_state,&z,1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
 memcpy(route_words,p,n*size);route_count=n;__atomic_store_n(&route_state,2,__ATOMIC_RELEASE);
}
void ft_note(unsigned k,int rc,uint32_t a,uint32_t b,uint32_t c){ft_save(&book,k,rc,a,b,c);}
static int line(int fd,unsigned k,FaultSlot *s){
 char b[64];unsigned n=0;
 const char *p="first_fault=";while(*p)b[n++]=*p++;
 uint32_t v[]={k,s->rc,s->a,s->b,s->c};
 for(unsigned i=0;i<5;i++){if(i)b[n++]=',';for(int j=28;j>=0;j-=4)b[n++]="0123456789abcdef"[(v[i]>>j)&15];}
 b[n++]='\n';return ksceIoWrite(fd,b,n)==(int)n;
}
int ft_dump(int fd){int ok=1;for(unsigned i=0;i<FT_COUNT;i++){FaultSlot s;if(ft_read(&book,i,&s)&&!line(fd,i,&s))ok=0;}
 if(__atomic_load_n(&route_state,__ATOMIC_ACQUIRE)==2)for(unsigned i=0;i<route_count;i++){
  char b[224];unsigned n=0;const char *p="failed_live_route=";while(*p)b[n++]=*p++;
  for(unsigned k=0;k<21;k++){if(k)b[n++]=',';for(int j=28;j>=0;j-=4)b[n++]="0123456789abcdef"[(route_words[i][k]>>j)&15];}
  b[n++]='\n';if(ksceIoWrite(fd,b,n)!=(int)n)ok=0;
 }return ok;}
