#ifndef VT_RESIDENT_DIAG_H
#define VT_RESIDENT_DIAG_H
#include "../4b35f/resident.h"
/* Stage is a fixed category, never a pointer or contents of a memory word.
 * Maintain the same strict field/ownership requirements as V1s. */
enum {RD_OK,RD_INPUT,RD_CONT_READ,RD_CONT_BACK,RD_IFP_READ,RD_IFP_SHAPE,RD_IF_BACK_READ,RD_IF_BACK,RD_NAME_READ,RD_NAME,RD_INDEX_READ,RD_INDEX,RD_FLAGS_READ,RD_FLAGS,RD_MTU_READ,RD_MTU,RD_STABILITY,RD_MODE,RD_ROUTE_INDEX,RD_OWNER};
static inline unsigned rd_capture(RIRead read,void *ctx,uintptr_t desc,uint32_t cont,RI *out){
 RI v={0};uint32_t back=0,ifp=0,name[2]={0};if(!read||!out||!desc||desc>UINT32_MAX||!cont||(cont&3))return RD_INPUT;
 v.desc=desc;v.container=cont;
 if(!ri_word(read,ctx,cont,0,&back))return RD_CONT_READ;
 if(back!=desc)return RD_CONT_BACK;
 if(!ri_word(read,ctx,cont,0x30,&ifp))return RD_IFP_READ;
 if(!ifp||(ifp&3)||ifp==cont||ifp==desc)return RD_IFP_SHAPE;
 v.ifnet=ifp;
 if(!ri_word(read,ctx,ifp,0,&back))return RD_IF_BACK_READ;
 if(back!=cont)return RD_IF_BACK;
 if(!ri_word(read,ctx,ifp,0x14,&name[0])||!ri_word(read,ctx,ifp,0x18,&name[1]))return RD_NAME_READ;
 if(memcmp(name,"other0",7))return RD_NAME;
 if(!ri_word(read,ctx,ifp,0x2c,&v.index))return RD_INDEX_READ;
 if(!v.index||v.index>65535)return RD_INDEX;
 if(!ri_word(read,ctx,ifp,0x30,&v.flags))return RD_FLAGS_READ;
 if((v.flags&0x8802u)!=0x8802u||v.flags>UINT16_MAX)return RD_FLAGS;
 if(!ri_word(read,ctx,ifp,0x40,&v.mtu))return RD_MTU_READ;
 if(v.mtu!=1500)return RD_MTU;
 *out=v;return RD_OK;
}
/* Active observation requires the independent exact route's interface
 * index, and two stable full reads. It is not a substitute for the initial
 * down-state proof, even if the earlier read was rejected. */
static inline unsigned rd_pair(const RI *a,const RI *b,unsigned idx,int up){
 if(!ri_same(a,b)||a->flags!=b->flags)return RD_STABILITY;
 if(idx&&a->index!=idx)return RD_ROUTE_INDEX;
 if(up?((a->flags&0x41u)!=0x41u):!vi_down_verified(a->flags,b->flags))return RD_MODE;
 return RD_OK;
}
#endif
