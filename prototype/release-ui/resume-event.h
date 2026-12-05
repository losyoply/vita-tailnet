#ifndef VT_RESUME_EVENT_H
#define VT_RESUME_EVENT_H
#include <psp2/appmgr.h>
#include "resume-policy.h"
/* Poll the calling application's own system-event queue. Do not call
 * a blocking receive when no event is reported. Coalesce queued RESUME
 * events into one display rebind on the main loop. */
static unsigned ui_resume_presented;
static int ui_resume_poll(void){
 static uint64_t last;
 static int last_rc=1,last_overlay=-1;
 uint64_t now=sceKernelGetSystemTimeWide();
 if(last&&now-last<100000ull)return 0;
 last=now;
 SceAppMgrAppState s={0};
 int rc=_sceAppMgrGetAppState(&s,sizeof s,0x03570000);
 if(rc!=last_rc){screen_log("ui_resume_state_rc",rc);last_rc=rc;}
 if(rc<0)return 0;
 if((int)s.isSystemUiOverlaid!=last_overlay){last_overlay=s.isSystemUiOverlaid;screen_log("ui_resume_overlay",last_overlay);}
 unsigned count=s.systemEventNum>8?8:s.systemEventNum;
 int rebind=0;
 for(unsigned i=0;i<count;i++){
  SceAppMgrSystemEvent e={0};
  rc=sceAppMgrReceiveSystemEvent(&e);
  if(rc<0){screen_log("ui_resume_receive_rc",rc);break;}
  screen_log("ui_resume_event",e.systemEvent);
  if(vt_ui_should_rebind(ui_resume_presented,rc,(uint32_t)e.systemEvent))rebind=1;
 }
 return rebind;
}
#endif
