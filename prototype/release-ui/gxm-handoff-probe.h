#ifndef VT_GXM_HANDOFF_PROBE_H
#define VT_GXM_HANDOFF_PROBE_H
#include <psp2/gxm.h>
#include <psp2/sharedfb.h>
#include <psp2/kernel/threadmgr.h>

/* Diagnostic only: initialize using the documented system-app pattern,
 * inspect the shared surface, then relinquish resources. No GPU context,
 * draw, map, framebuffer write, Begin/End, or global shell hook. */
static void handoff_no_swap(const void *data){(void)data;}
static void gxm_handoff_probe(void){
 SceGxmInitializeParams p={0};
 p.flags=0x0a;
 p.displayQueueMaxPendingCount=2;
 p.displayQueueCallback=handoff_no_swap;
 p.displayQueueCallbackDataSize=sizeof(uint32_t);
 p.parameterBufferSize=2u*1024u*1024u;
 screen_log("gxm_probe_start",1);
 int rc=sceGxmVshInitialize(&p);
 screen_log("gxm_probe_init",rc);
 if(rc<0)return;
 for(unsigned i=0;i<10;i++){
  SceSharedFbInfo f={0};
  SceUID h=sceSharedFbOpen(1);
  screen_log("gxm_probe_open",h);
  int ready=0;
  if(h>=0){
   rc=sceSharedFbGetInfo(h,&f);
   screen_log("gxm_probe_info",rc);
   if(rc>=0){
    uintptr_t a=(uintptr_t)f.fb_base,b=(uintptr_t)f.fb_base2;
    screen_log("gxm_probe_index",f.index);
    screen_log("gxm_probe_offset",(int)(b-a));
    screen_log("gxm_probe_size",f.fb_size);
    screen_log("gxm_probe_stride",f.stride);
    uint64_t n=(uint64_t)f.stride*UI_H*4u;
    ready=f.index==0&&a&&b>a&&f.width==UI_W&&f.height==UI_H&&f.stride>=UI_W&&f.stride<=2048&&f.fb_size>0&&(uint64_t)(b-a)>=n&&(uint64_t)(b-a)+n<=(uint64_t)f.fb_size;
   }
   rc=sceSharedFbClose(h);
   screen_log("gxm_probe_close",rc);
   if(rc<0)break;
  }
  if(ready){screen_log("gxm_probe_handoff_ready",i+1);break;}
  if(i==9)screen_log("gxm_probe_not_ready",10);
  else sceKernelDelayThread(100000);
 }
 screen_log("gxm_probe_terminate",sceGxmTerminate());
}
#endif
