#ifndef VT_RESIDENT_H
#define VT_RESIDENT_H
#include <stdint.h>
#include <string.h>
#include "../4b356/idle.h"
/* Read-only observation of the reference driver's descriptor/container/ifnet
 * chain. These offsets are a firmware hypothesis, not a new write ABI.
 * Caller must supply an owned descriptor and a bounded retained-word reader.
 * No guessed address, arbitrary traversal or queue inference. */
typedef int (*RIRead)(void *,uintptr_t,uint32_t *);
typedef struct {uintptr_t desc,container,ifnet;uint32_t index,flags,mtu;} RI;
static inline int ri_add(uintptr_t p,unsigned off,uintptr_t *out){if(!p||(p&3)||p>UINTPTR_MAX-off-3u)return 0;*out=p+off;return 1;}
static inline int ri_word(RIRead read,void *ctx,uintptr_t p,unsigned off,uint32_t *out){uintptr_t a;return ri_add(p,off,&a)&&read(ctx,a,out);}
static inline int ri_capture(RIRead read,void *ctx,uintptr_t desc,uint32_t cont,RI *out){
 RI v={0};uint32_t back=0,ifp=0,name[2]={0};if(!read||!out||!desc||desc>UINT32_MAX||!cont||(cont&3))return 0;
 v.desc=desc;v.container=cont;
 if(!ri_word(read,ctx,cont,0,&back)||back!=desc||!ri_word(read,ctx,cont,0x30,&ifp)||!ifp||(ifp&3)||ifp==cont||ifp==desc)return 0;
 v.ifnet=ifp;
 if(!ri_word(read,ctx,ifp,0,&back)||back!=cont||!ri_word(read,ctx,ifp,0x14,&name[0])||!ri_word(read,ctx,ifp,0x18,&name[1])||memcmp(name,"other0",7))return 0;
 if(!ri_word(read,ctx,ifp,0x2c,&v.index)||!v.index||v.index>65535||!ri_word(read,ctx,ifp,0x30,&v.flags)||!ri_word(read,ctx,ifp,0x40,&v.mtu)||v.mtu!=1500||(v.flags&0x8802u)!=0x8802u||v.flags>UINT16_MAX)return 0;
 *out=v;return 1;
}
static inline int ri_same(const RI *a,const RI *b){return a->desc==b->desc&&a->container==b->container&&a->ifnet==b->ifnet&&a->index==b->index&&a->mtu==b->mtu;}
static inline int ri_idle(const RI *initial,const RI *a,const RI *b,unsigned expected_index){return expected_index&&ri_same(initial,a)&&ri_same(a,b)&&a->index==expected_index&&a->flags==b->flags&&vi_down_verified(initial->flags,a->flags);}
#endif
