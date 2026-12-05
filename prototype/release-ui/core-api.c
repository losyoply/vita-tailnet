#include <psp2/kernel/modulemgr.h>
#include <psp2/bgapputil.h>
#include <string.h>
#include "core-api.h"
extern int vtBackgroundStatus(void),vtBackgroundLaunchState(void),vtBackgroundHandoff(unsigned,unsigned),vtBackgroundAuditInfo(void);
#ifdef VT_SERVICE_CLI
extern int vtBackgroundRequestStop(unsigned),vtBackgroundReap(void);
#endif
int module_start(SceSize argc,const void *args){RcCoreApi *p=0;if(argc!=sizeof p||!args)return -1;memcpy(&p,args,sizeof p);if(!p||p->status||p->launch_state||p->handoff||p->audit||p->start_bg)return -1;*p=(RcCoreApi){vtBackgroundStatus,vtBackgroundLaunchState,vtBackgroundHandoff,vtBackgroundAuditInfo,sceBgAppUtilStartBgApp
#ifdef VT_SERVICE_CLI
,vtBackgroundRequestStop,vtBackgroundReap
#endif
};return SCE_KERNEL_START_SUCCESS;}
int module_stop(SceSize argc,const void *args){(void)argc;(void)args;return SCE_KERNEL_STOP_CANCEL;}
