/* Compile/link-only PSV adapter. No export table, hooks or auto-loading.
 * Trusted kernel lifecycle calls bind/release; user requests cannot bind. */
#include "ipc.h"
#include <psp2kern/kernel/processmgr.h>
#include <psp2kern/kernel/sysmem.h>
#include <psp2kern/kernel/threadmgr.h>
extern int ksceKernelSysrootGetProcessTitleId(SceUID,char *,SceSize);
static struct vt_ipc service;
static SceUID mutex=-1;
static int is_shell(SceUID pid){char title[32]={0};return pid>0&&ksceKernelSysrootGetProcessTitleId(pid,title,sizeof title)>=0&&!memcmp(title,"main\0",5);}
static int in(void *dst,const void *src,size_t n){return ksceKernelMemcpyUserToKernel(dst,src,(SceSize)n)<0;}
static int out(void *dst,const void *src,size_t n){return ksceKernelMemcpyKernelToUser(dst,src,(SceSize)n)<0;}
static const struct vt_copy copies={in,out};
static int lock(void){return mutex>=0&&ksceKernelTryLockMutex(mutex,1)>=0;}
static void unlock(void){ksceKernelUnlockMutex(mutex,1);}
int vt_vita_init(void){if(mutex>=0)return EBUSY;mutex=ksceKernelCreateMutex("vt_ipc",0,0,NULL);return mutex<0?EIO:0;}
int vt_vita_bind(SceUID pid){if(!lock())return EBUSY;int rc=vt_bind(&service,pid,is_shell(pid));unlock();return rc;}
int vt_vita_online(int on){if(!lock())return EBUSY;int rc=vt_online(&service,on);unlock();return rc;}
int vt_vita_release(void){if(!lock())return EBUSY;vt_release(&service);unlock();return 0;}
int vt_vita_request(void *user,uint32_t size){if(!lock())return EBUSY;SceUID pid=ksceKernelGetProcessId();int rc=vt_call(&service,pid,is_shell(pid),user,size,&copies);unlock();return rc;}
int vt_vita_tx(const struct cfg_event *e){if(!lock())return EBUSY;int rc=vt_kernel_tx(&service,e);unlock();return rc;}
int vt_vita_rx(struct vt_msg *m){if(!lock())return EBUSY;int rc=vt_kernel_rx(&service,m);unlock();return rc;}
/* Module owner must quiesce ALL callers first; no live unload support yet. */
int vt_vita_fini(void){if(!lock())return EBUSY;vt_release(&service);unlock();int rc=ksceKernelDeleteMutex(mutex);if(rc>=0)mutex=-1;return rc<0?EIO:0;}
