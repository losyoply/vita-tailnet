#ifndef VT_PA_CONTRACT_H
#define VT_PA_CONTRACT_H
#include <stdint.h>
#include <stddef.h>
typedef int (*PAQuery)(void *,uintptr_t,uintptr_t *);
typedef struct {int mode;uintptr_t base;} PAProof;
/* Reject negative or unknown status, and require actual output twice.
 * Distinct sentinels distinguish a legitimate zero address from no output. */
static inline int pa_sample(PAQuery query,void *ctx,uintptr_t va,int mode,uintptr_t *out){
 uintptr_t a=UINTPTR_MAX,b=UINTPTR_MAX-1u;
 if(!query||!out||!va||(va&3u))return -1;
 int r=query(ctx,va,&a),s=query(ctx,va,&b);
 if((r!=0&&r!=1)||r!=s||(mode>=0&&mode!=r)||a==UINTPTR_MAX||b==UINTPTR_MAX-1u||a!=b||(a&4095u)!=(va&4095u))return -1;
 *out=a;return r;
}
/* Calibration is restricted to a separately allocated, page-aligned
 * 4 KiB control block with independently proven extent and ownership. */
static inline int pa_calibrate(PAQuery query,void *ctx,uintptr_t va,PAProof *out){
 uintptr_t a=0,b=0,c=0;
 if(!out||!va||(va&4095u)||va>UINTPTR_MAX-4092u)return 0;
 int mode=pa_sample(query,ctx,va,-1,&a);
 if(mode<0||(a&4095u)||a>UINTPTR_MAX-4092u)return 0;
 if(pa_sample(query,ctx,va+4u,mode,&b)!=mode||b!=a+4u||
    pa_sample(query,ctx,va+4092u,mode,&c)!=mode||c!=a+4092u)return 0;
 *out=(PAProof){mode,a};return 1;
}
static inline int pa_same(const PAProof *a,const PAProof *b){return a->mode==b->mode&&a->base==b->base;}
#endif
