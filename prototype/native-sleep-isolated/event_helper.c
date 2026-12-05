#include <psp2/kernel/modulemgr.h>
#include <string.h>
#include "event_api.h"
extern int vtNativeSleepEvent(void);
int module_start(SceSize argc,const void *args){
 NativeEventAPI *api=NULL;if(argc!=sizeof api||!args)return -1;
 memcpy(&api,args,sizeof api);if(!api||api->event)return -1;
 api->event=vtNativeSleepEvent;return SCE_KERNEL_START_SUCCESS;
}
int module_stop(SceSize argc,const void *args){(void)argc;(void)args;return SCE_KERNEL_STOP_CANCEL;}
