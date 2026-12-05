#ifndef VT_REARM_SEQUENCE_H
#define VT_REARM_SEQUENCE_H
#include <stdint.h>
/* Same sequence observed on Vita in native probe 65. UP is an
 * administrative request, RUNNING is independent driver evidence. */
enum { RS_UNKNOWN,RS_DOWN,RS_UP_PENDING,RS_RUNNING };
static inline unsigned rs_flags(uint32_t initial,uint32_t flags){
 if(initial>0xffffu||flags>0xffffu||(initial&0x41u)||((initial^flags)&~0x441u)||(flags&0x8802u)!=0x8802u)return RS_UNKNOWN;
 if(!(flags&1u))return (flags&0x40u)?RS_UNKNOWN:RS_DOWN;
 return (flags&0x441u)==0x41u?RS_RUNNING:RS_UP_PENDING;
}
/* Require identity, alias, generation and ownership before all mutations;
 * no route additions until the driver is running. */
enum { RS_DENY,RS_ENABLE,RS_WAIT,RS_ROUTES };
static inline unsigned rs_action(unsigned state,int lease,int identity,int alias,int underlay){
 if(!lease||!identity||!alias||!underlay)return RS_DENY;
 return state==RS_DOWN?RS_ENABLE:state==RS_UP_PENDING?RS_WAIT:state==RS_RUNNING?RS_ROUTES:RS_DENY;
}
#endif
