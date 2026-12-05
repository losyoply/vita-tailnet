#ifndef VT_SHARED_PRESENT_H
#define VT_SHARED_PRESENT_H
#include <psp2/sharedfb.h>
#include <psp2/gxm.h>
#include <psp2/kernel/threadmgr.h>
#include "shared-policy.h"
/* The system-app display plane belongs to SceShell. Keep the existing
 * CPU canvas; obtain a writable shared backbuffer only within Begin/End.
 * Reference: VitaSDK sharedfb.h and xerpi/libvita2d's system-app path.
 * Do not patch SceShell or introduce GXM rendering. */
static SceUID screen_shared=-1;
static SceSharedFbInfo screen_shared_info;
/* 1 = safe legacy fallback; 2 = ownership uncertain, stop UI. */
static int shared_gxm_ready,shared_failed;
static void shared_no_swap(const void *data){(void)data;}
static int shared_gxm_init(void){
 SceGxmInitializeParams p={0};
 p.flags=SCE_GXM_INITIALIZE_FLAG_SHARED_SYNC|SCE_GXM_INITIALIZE_FLAG_SHAREDPB_OPEN;
 p.displayQueueMaxPendingCount=2;
 p.displayQueueCallback=shared_no_swap;
 p.displayQueueCallbackDataSize=sizeof(uint32_t);
 p.parameterBufferSize=0x40000;
 int rc=sceGxmVshInitialize(&p);screen_log("shared_gxm_open",rc);
 if(rc<0){
  p.flags=SCE_GXM_INITIALIZE_FLAG_SHARED_SYNC|SCE_GXM_INITIALIZE_FLAG_PB_LPDDR;
  rc=sceGxmVshInitialize(&p);screen_log("shared_gxm_private",rc);
 }
 shared_gxm_ready=rc>=0;return shared_gxm_ready;
}
static void shared_shutdown(void){
 if(screen_shared>=0){int rc=sceSharedFbClose(screen_shared);screen_log("shared_close",rc);if(rc<0){shared_failed=2;return;}screen_shared=-1;}
 if(shared_gxm_ready){int rc=sceGxmTerminate();screen_log("shared_gxm_term",rc);if(rc>=0)shared_gxm_ready=0;}
}
static int shared_geometry(const SceSharedFbInfo *f){
 return vt_shared_geometry((uintptr_t)f->fb_base,(uintptr_t)f->fb_base2,f->fb_size,f->stride,f->width,f->height,f->index);
}
static int shared_open(void){
 static int last_open=-1,last_info=-1,last_index=-1;screen_shared=_sceSharedFbOpen(1,0x03600000);if(screen_shared<0){if(last_open!=screen_shared)screen_log("shared_open",screen_shared);last_open=screen_shared;return 0;}
 if(last_open<0){screen_log("shared_open",screen_shared);}last_open=0;
 memset(&screen_shared_info,0,sizeof screen_shared_info);
 int r=sceSharedFbGetInfo(screen_shared,&screen_shared_info);if(last_info!=r)screen_log("shared_info",r);
 if(r>=0&&(last_info!=r||last_index!=screen_shared_info.index)){screen_log("shared_size",screen_shared_info.fb_size);screen_log("shared_stride",screen_shared_info.stride);screen_log("shared_width",screen_shared_info.width);screen_log("shared_height",screen_shared_info.height);screen_log("shared_index",screen_shared_info.index);screen_log("shared_offset",(int)((uintptr_t)screen_shared_info.fb_base2-(uintptr_t)screen_shared_info.fb_base));last_index=screen_shared_info.index;}last_info=r;
 if(r>=0&&screen_shared_info.index==2&&shared_geometry(&screen_shared_info))return 1;
 int close_rc=sceSharedFbClose(screen_shared);if(close_rc<0){screen_log("shared_close_failed",close_rc);shared_failed=2;return 0;}screen_shared=-1;return 0;
}
static int shared_submit(const uint32_t *pixels){
 static int last_begin=-1,last_end=-1;SceSharedFbInfo f=screen_shared_info;
 if(shared_failed)return 0;
 UI_PROGRESS(UP_SUBMIT);int r=sceSharedFbBegin(screen_shared,&f);if(r!=last_begin){screen_log("shared_begin",r);last_begin=r;}if(r<0){shared_failed=1;shared_shutdown();return 0;}
 int ok=shared_geometry(&f)&&f.fb_base==screen_shared_info.fb_base&&f.fb_base2==screen_shared_info.fb_base2&&f.fb_size==screen_shared_info.fb_size&&f.stride==screen_shared_info.stride;
 if(ok){uint32_t *dst=(uint32_t *)(vt_shared_back_index(f.index)==0?f.fb_base:f.fb_base2);for(unsigned y=0;y<UI_H;y++)memcpy(dst+y*(unsigned)f.stride,pixels+y*UI_W,UI_W*sizeof(uint32_t));__atomic_thread_fence(__ATOMIC_SEQ_CST);}
 else screen_log("shared_geometry_refused",-1);
 UI_PROGRESS(UP_VBLANK);r=sceSharedFbEnd(screen_shared);if(r!=last_end){screen_log("shared_end",r);last_end=r;}if(r<0){shared_failed=2;return 0;}if(!ok){shared_failed=1;shared_shutdown();return 0;}return 1;
}
/* Wait for shell handoff before any legacy display submission. Keep GXM
 * initialized only on success. CPU canvas remains the only renderer. */
static void shared_start(void){
 if(!shared_gxm_init())return;
 for(unsigned i=0;i<10;i++){
  if(shared_open()){screen_log("shared_handoff_ready",i+1);return;}
  if(shared_failed)return;
  if(i!=9)sceKernelDelayThread(250000);
 }
 screen_log("shared_handoff_not_ready",10);shared_shutdown();
}
#endif
