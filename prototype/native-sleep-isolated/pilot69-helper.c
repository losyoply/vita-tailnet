#include <psp2/kernel/modulemgr.h>
#include <string.h>
#include "pilot69-api.h"
extern int vtNativeSleepEvent(void),vtPilot69(void *,unsigned);
int module_start(SceSize argc,const void *args){NativeEventAPI *p=NULL;if(argc!=sizeof p||!args)return -1;memcpy(&p,args,sizeof p);if(!p||p->event||p->pilot)return -1;p->event=vtNativeSleepEvent;p->pilot=vtPilot69;return SCE_KERNEL_START_SUCCESS;}
int module_stop(SceSize argc,const void *args){(void)argc;(void)args;return SCE_KERNEL_STOP_CANCEL;}
