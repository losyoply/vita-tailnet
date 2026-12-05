#ifndef VT_RECOVERY_UI_H
#define VT_RECOVERY_UI_H
#include "../4b3a2/alias_recovery.h"
#include <string.h>
/* Recovery does not grant reuse. Distinct, read-only kernel status. */
enum { RU_UNAVAILABLE, RU_READY, RU_RUNNING, RU_NETWORK_CLEAN, RU_FAILED };
enum { RU_BEGIN, RU_BEFORE_ALIAS, RU_BEFORE_DOWN, RU_CHECK_IDLE, RU_ABORT, RU_COMMIT };
typedef union { uint32_t words[256]; ARPlan plan; } RUScratch;
typedef int (*RUCall)(unsigned,void *,uint32_t);
typedef int (*RUAlias)(ARProgress *,const ARPlan *,void *,int (*)(void *,const ARPlan *,unsigned));
typedef struct { RUCall call; RUScratch scratch; ARPlan plan; } RUContext;
static inline int ru_guard(void *ctx,const ARPlan *p,unsigned stage){RUContext *r=ctx;
 if(!p||memcmp(p,&r->plan,sizeof *p)||stage>2)return 0;
 return r->call(stage+1,&r->scratch,sizeof r->scratch)==0;
}
/* Only call after explicit user action. Every failure is terminal for this
 * attempt. Never report success until the socket is closed and the kernel
 * independently verifies the retained interface one more time. */
static inline int ru_run(RUContext *r,RUCall call,RUAlias alias){
 if(!r||!call||!alias)return EINVAL;
 memset(r,0,sizeof *r);r->call=call;
 int rc=call(RU_BEGIN,&r->scratch,sizeof r->scratch);if(rc)return rc;
 memcpy(&r->plan,&r->scratch.plan,sizeof r->plan);
 ARProgress p={0};
 if(!ar_valid(&r->plan)||(rc=alias(&p,&r->plan,r,ru_guard))||p.state!=AR_DONE){(void)call(RU_ABORT,&r->scratch,sizeof r->scratch);return rc?rc:ESTALE;}
 rc=call(RU_COMMIT,&r->scratch,sizeof r->scratch);
 if(rc)(void)call(RU_ABORT,&r->scratch,sizeof r->scratch);
 return rc;
}
#endif
