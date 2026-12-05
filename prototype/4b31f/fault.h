#ifndef VT41_FAULT_H
#define VT41_FAULT_H
#include <stdint.h>
/* First error per boundary. Concurrent callers reserve, fill, publish;
 * readers never inspect a partly written slot. No keys or packet data. */
enum { FT_POST=0,FT_REPORT_SCOPE,FT_PIN,FT_ROUTE,FT_INDEX,FT_SCOPE_TIME,FT_STEP,FT_USER,FT_SNAPSHOT,FT_LIFE_CHECK,FT_LIFE_STEP,FT_LIFE_USER,FT_LIFE_UNLOCK,FT_LIFE_NATIVE,FT_LIFE_OFFER,FT_ROUTE_SERVICE,FT_WORKER,FT_LIFE_GATE,FT_CHANNEL_GATE,FT_CHANNEL_EVENT,FT_GM_GATE,FT_COUNT };
typedef struct {unsigned state;uint32_t rc,a,b,c;} FaultSlot;
typedef struct {FaultSlot s[FT_COUNT];} FaultBook;
static inline void ft_save(FaultBook *f,unsigned k,int rc,uint32_t a,uint32_t b,uint32_t c){
 if(!f||k>=FT_COUNT||!rc)return;
 unsigned expected=0;if(!__atomic_compare_exchange_n(&f->s[k].state,&expected,1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
 FaultSlot *s=&f->s[k];s->rc=(uint32_t)rc;s->a=a;s->b=b;s->c=c;
 __atomic_store_n(&s->state,2,__ATOMIC_RELEASE);
}
static inline int ft_read(const FaultBook *f,unsigned k,FaultSlot *out){
 if(!f||!out||k>=FT_COUNT||__atomic_load_n(&f->s[k].state,__ATOMIC_ACQUIRE)!=2)return 0;
 *out=f->s[k];return 1;
}
void ft_note(unsigned,int,uint32_t,uint32_t,uint32_t);
int ft_dump(int);
#endif
