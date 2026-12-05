#ifndef VT_MANAGER_ENTRY_H
#define VT_MANAGER_ENTRY_H
/* Included only in the matched foreground service manager. */
#include <psp2/net/net.h>
#include <psp2/kernel/modulemgr.h>
#include "../native-sleep-isolated/pilot69-api.h"
#include "../native-sleep-isolated/generated-bg91-simple-owner/pilot70-wire.h"
#include <errno.h>
extern int vt_manager_recover_native(int (*api)(void *,unsigned));
static NativeEventAPI rc_native;
static unsigned rc_native_net;
static unsigned char rc_net_mem[64*1024] __attribute__((aligned(64)));
static int rc_simple_recover(void){
 if(!rc_native.pilot){NativeEventAPI *p=&rc_native;int status=-1;SceUID id=sceKernelLoadStartModule("ux0:app/VTBG00003/vt_event_bg91.suprx",sizeof p,&p,0,NULL,&status);if(id<0||status||!rc_native.pilot)return ESTALE;}
 if(!rc_native_net){
  int rc=sceSysmoduleIsLoaded(SCE_SYSMODULE_NET);if(rc<0)rc=sceSysmoduleLoadModule(SCE_SYSMODULE_NET);if(rc<0)return EIO;
  SceNetInitParam param={.memory=rc_net_mem,.size=sizeof rc_net_mem,.flags=0};rc=sceNetInit(&param);if(rc<0)return EIO;rc_native_net=1;
 }
 int rc=vt_manager_recover_native(rc_native.pilot);if(rc)return rc;
 P69Message scratch={0};rc=rc_api.handoff(8,(unsigned)(uintptr_t)&scratch);screen_log("simple_release_rc",rc);
 return rc<0?-rc:rc;
}
#endif
