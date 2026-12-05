#ifndef VT_OS_AUDIT_H
#define VT_OS_AUDIT_H
#include "../4b2f2/final-identity.h"
#include "../4b356/idle.h"
/* System-visible state only, not a firmware queue barrier or proof of
 * descriptor ownership. No memory pointers, IP addresses or foreign MACs
 * exported. The caller must never grant rearm based on this alone. */
enum {OA_IDLE=1,OA_ABSENT=2,OA_LIST=3,OA_IDENTITY=4,OA_FLAGS=5,OA_ADDRESS=6,OA_OTHER=7,OA_SOCKET=8,OA_CLOSE=9};
typedef struct {unsigned status,index,flags,count,mac_shape;int list_a,list_b,flag_rc,addr_rc,socket_rc,close_rc;} OAudit;
typedef struct {void *ctx;int (*list)(void *,Buffer *);int (*flags)(void *,const char *,uint32_t *);int (*addr)(void *,const char *);} OAOps;
static inline void oa_query(const OAOps *op,Buffer *a,Buffer *b,OAudit *o){
 *o=(OAudit){.status=OA_LIST};prepare(a);prepare(b);o->list_a=op->list(op->ctx,a);o->list_b=op->list(op->ctx,b);
 int n=o->list_a,m=o->list_b;if(!unique_indices(a,n)||!unique_indices(b,m)||!stable_names(a,n,b,m)||!preserved_indices(a,n,b,m))return;
 o->count=(unsigned)n;int i=locate(a,n,"other0"),j=locate(b,m,"other0");
 if(locate(a,n,"lo0")<0||locate(a,n,"wlan0")<0){o->status=OA_IDENTITY;return;}
 for(unsigned k=1;k<8;k++){char name[]="other0";name[5]=(char)('0'+k);uint32_t f=0;if(locate(a,n,name)>=0||op->flags(op->ctx,name,&f)!=-6){o->status=OA_OTHER;return;}}
 uint32_t f=0,g=0;o->flag_rc=op->flags(op->ctx,"other0",&f);
 if(i<0&&j<0&&o->flag_rc==-6){o->status=OA_ABSENT;return;}
 o->status=OA_IDENTITY;if(i<0||j<0)return;
 const uint8_t mac[6]={2,0x56,0x54,0x30,1,1};const uint8_t *p=row(a,i),*q=row(b,j);unsigned shape=mac_mask(p,mac);o->mac_shape=shape;
 if((shape!=1&&shape!=3)||mac_mask(q,mac)!=shape||word(p+0x58)!=1500||word(p+0x5c)!=1500||word(q+0x58)!=1500||word(q+0x5c)!=1500)return;
 o->index=list_index(p);o->flags=f;o->status=OA_FLAGS;
 if(o->flag_rc||op->flags(op->ctx,"other0",&g)||f!=g||!vi_down_verified(0x8802,f))return;
 o->status=OA_ADDRESS;o->addr_rc=op->addr(op->ctx,"other0");if(o->addr_rc!=-49&&o->addr_rc!=-6)return;
 o->status=OA_IDLE;
}
#endif
