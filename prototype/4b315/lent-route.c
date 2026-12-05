#include "lent-route.h"
#include "mail.h"
#include "../4b30f/vita-scope.h"
#include <psp2kern/kernel/cpu.h>
#include <psp2kern/kernel/processmgr.h>
#include <psp2kern/kernel/threadmgr.h>
#include <psp2kern/kernel/sysmem.h>
extern int vpin_check(uint32_t);
extern int ksceKernelSysrootGetProcessTitleId(SceUID,char *,SceSize);
/* Separate from native worker context. Only the pinned main-thread syscall
 * may use k, scratch, or service. Worker consumes mailbox scalar result. */
static RouteMail mail;static VKS k;static uint32_t pid,opened;static uint64_t run_owner;static unsigned service_busy;
void *vr_reply_scratch;
static const uint8_t zeros[1024];
static uint64_t now(void){return (uint64_t)ksceKernelGetSystemTimeWide()/1000u;}
int vr_lent_open(uint32_t p,uint64_t o){if(!p||!o||vpin_check(p))return EACCES;if(__atomic_exchange_n(&opened,1,__ATOMIC_ACQ_REL))return EBUSY;pid=p;run_owner=o;return 0;}
static int request_scope(unsigned op,uint64_t owner,unsigned *idx){if(!idx)return EINVAL;*idx=0;if(!opened||owner!=run_owner||rm_post(&mail,op,owner,now()))return ESTALE;for(;;){int rc=rm_take(&mail,now(),idx);if(rc!=EAGAIN)return rc;ksceKernelDelayThread(1000);}}
int vr_lent_capture(uint64_t owner){unsigned i;return request_scope(RM_CAPTURE,owner,&i);}
int vr_lent_live(uint64_t owner,unsigned *idx){return request_scope(RM_LIVE,owner,idx);}
int vr_lent_restore(void){unsigned i;return request_scope(RM_RESTORE,run_owner,&i);}
int vr_lent_quiesced(void){return !__atomic_load_n(&service_busy,__ATOMIC_ACQUIRE)&&rm_state(&mail)!=RM_POSTED&&rm_state(&mail)!=RM_BUSY;}
static int caller(void){SceUID p=ksceKernelGetProcessId();char t[32]={0};return opened&&p>0&&(uint32_t)p==pid&&ksceKernelGetThreadId()==ksceKernelGetProcessMainThread(p)&&ksceKernelSysrootGetProcessTitleId(p,t,sizeof t)>=0&&!memcmp(t,"VTDI00041",10);}
static int service(void *buf,uint32_t cap){if(!caller())return EACCES;if(__atomic_exchange_n(&service_busy,1,__ATOMIC_ACQ_REL))return EBUSY;unsigned op=0,idx=0;uint64_t owner=0;int rc=rm_claim(&mail,&op,&owner);if(rc)goto out;
 uintptr_t x=(uintptr_t)buf;rc=EACCES;if(owner!=run_owner||vpin_check(pid)||cap!=sizeof zeros||!x||(x&3u)||x>UINTPTR_MAX-cap)goto reply;
 /* Exact 45 endpoint lookup convention and full checked user copy. */
 SceUID first=ksceKernelFindProcMemBlockByAddr(pid,buf,0),last=ksceKernelFindProcMemBlockByAddr(pid,(const void *)(x+cap-1),0);if(first<0||first!=last||ksceKernelMemcpyKernelToUser(buf,zeros,sizeof zeros))goto reply;
 vr_reply_scratch=buf;
 if(op==RM_CAPTURE)rc=k.scope.captured?vks_preflight(&k):vks_capture(&k,owner);else if(op==RM_LIVE)rc=vks_live(&k,owner,&idx);else if(op==RM_RESTORE)rc=vks_restored(&k);else rc=EINVAL;
 vr_reply_scratch=NULL;if(ksceKernelMemcpyKernelToUser(buf,zeros,sizeof zeros)||vpin_check(pid))rc=ESTALE;
reply:if(rm_reply(&mail,rc,idx))rc=ESTALE;
out:__atomic_store_n(&service_busy,0,__ATOMIC_RELEASE);return rc;}
int vt41RouteService(void *buf,uint32_t cap){int saved;ENTER_SYSCALL(saved);int rc=service(buf,cap);EXIT_SYSCALL(saved);return rc;}
