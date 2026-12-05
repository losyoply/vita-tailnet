#ifndef VT_UI_PROGRESS_H
#define VT_UI_PROGRESS_H
#include <psp2/kernel/threadmgr.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/io/fcntl.h>
#include <stdio.h>
#include "data-layout.h"
/* Diagnostic only. One fixed-size snapshot, at most once per two seconds.
 * The monitor never calls display, input, networking, or core APIs. */
enum {UP_LOOP=1,UP_PAD,UP_TOUCH,UP_LIVE,UP_LOGIN,UP_PREREQ,UP_DRAW,UP_SUBMIT,UP_VBLANK,UP_DELAY};
static unsigned ui_progress_stage,ui_progress_seq,ui_progress_stop;
#define UI_PROGRESS(stage) do{__atomic_store_n(&ui_progress_stage,(stage),__ATOMIC_RELAXED);__atomic_add_fetch(&ui_progress_seq,1,__ATOMIC_RELEASE);}while(0)
static int ui_progress_monitor(SceSize n,void *arg){(void)n;(void)arg;while(!__atomic_load_n(&ui_progress_stop,__ATOMIC_ACQUIRE)){char b[120];unsigned seq=__atomic_load_n(&ui_progress_seq,__ATOMIC_ACQUIRE),stage=__atomic_load_n(&ui_progress_stage,__ATOMIC_RELAXED);int len=snprintf(b,sizeof b,"pid=%08x seq=%u stage=%u stamp=%llu\n",(unsigned)sceKernelGetProcessId(),seq,stage,(unsigned long long)sceKernelGetSystemTimeWide());SceUID f=sceIoOpen(VT_FILE("ui-progress.txt"),SCE_O_WRONLY|SCE_O_CREAT|SCE_O_TRUNC,0666);if(f>=0){if(len>0&&len<(int)sizeof b)(void)sceIoWrite(f,b,len);sceIoClose(f);}sceKernelDelayThread(2000000);}return 0;}
static void ui_progress_start(void){SceUID t=sceKernelCreateThread("vt_ui_progress",ui_progress_monitor,0x10000100,0x4000,0,0,NULL);if(t>=0){if(sceKernelStartThread(t,0,NULL)<0)sceKernelDeleteThread(t);}}
#endif
