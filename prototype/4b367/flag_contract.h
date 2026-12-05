#ifndef VT_FLAG_CONTRACT_H
#define VT_FLAG_CONTRACT_H
#include "../4b363/resident_diag.h"
/* Only the existing SIOCGIFFLAGS 16-bit readback, after a successful
 * da_remove, can provide the independent comparison for idle.
 * The upper half of the retained word is not an established flags ABI. */
typedef struct {uint32_t raw;unsigned valid;} FlagObservation;
enum {RD_FLAGS_OS=20};
static inline unsigned rf_encode(unsigned command,uint32_t flags){
 return (command==4u&&vi_down_verified(0x8802u,flags))?command|(flags<<16):0;
}
static inline int rf_decode(unsigned command,uint32_t *flags){
 if(!flags||(command&0xffffu)!=4u||!vi_down_verified(0x8802u,command>>16))return 0;
 *flags=command>>16;return 1;
}
static inline unsigned rf_flags(uint32_t raw,uint32_t expected,uint32_t *out){
 uint32_t low=raw&0xffffu;
 if(!out||(low&0x8802u)!=0x8802u)return RD_FLAGS;
 if(expected){
  if(!vi_down_verified(0x8802u,expected)||low!=expected)return RD_FLAGS_OS;
 }else if(raw>UINT16_MAX)return RD_FLAGS;
 *out=low;return RD_OK;
}
/* Keep the established pointer chain, shape, MTU and index checks.
 * No additional addresses or writes. Compare the exact word twice,
 * but only export 16-bit flags and presence of any upper bits. */
static inline unsigned rf_capture(RIRead read,void *ctx,uintptr_t desc,uint32_t cont,uint32_t expected,RI *out,FlagObservation *obs){
 RI v={0};uint32_t back=0,ifp=0,name[2]={0},raw=0;
 if(!read||!out||!obs||!desc||desc>UINT32_MAX||!cont||(cont&3))return RD_INPUT;
 *obs=(FlagObservation){0};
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
 if(!ri_word(read,ctx,ifp,0x30,&raw))return RD_FLAGS_READ;
 *obs=(FlagObservation){raw,1};
 unsigned rc=rf_flags(raw,expected,&v.flags);if(rc)return rc;
 if(!ri_word(read,ctx,ifp,0x40,&v.mtu))return RD_MTU_READ;
 if(v.mtu!=1500)return RD_MTU;
 *out=v;return RD_OK;
}
static inline unsigned rf_pair(const RI *a,const RI *b,const FlagObservation *x,const FlagObservation *y,unsigned idx,int up){
 if(!x->valid||!y->valid||x->raw!=y->raw)return RD_STABILITY;
 return rd_pair(a,b,idx,up);
}
#endif
