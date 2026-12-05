/* Diagnostic only. Same OS background launch and existing kernel wake
 * reporter. No network initialization, VPN, power lock or keep-awake.
 * The two durable records prove that the very same process ran on both
 * sides of a confirmed wake, not merely that the title could relaunch. */
#include <psp2/appmgr.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/sysmodule.h>
#include <psp2/notificationutil.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/threadmgr.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
extern int vtWakeGate(void);
extern int vtBackgroundHandoff(unsigned,unsigned),vtBackgroundShouldStop(void);
static int save(unsigned pid,uint64_t stamp,const char *suffix,int gate,unsigned event){
 char path[128],line[160];
 int n=snprintf(path,sizeof path,"ux0:data/vita-tailnet/survival-%08x-%016llx-%s.txt",pid,(unsigned long long)stamp,suffix);
 if(n<0||n>=(int)sizeof path)return -1;
 n=snprintf(line,sizeof line,"pid=%08x tid=%08x start_us=%llu now_us=%llu gate=%08x event=%08x\n",pid,(unsigned)sceKernelGetThreadId(),(unsigned long long)stamp,(unsigned long long)sceKernelGetSystemTimeWide(),(unsigned)gate,event);
 if(n<0||n>=(int)sizeof line)return -1;
 /* Use the same open/stat/sync sequence as the existing proven exit log. */
 SceIoStat st={0};if((uint32_t)sceIoGetstat(path,&st)!=0x80010002u)return -2;
 int fd=sceIoOpen(path,SCE_O_RDWR|SCE_O_CREAT,0777);if(fd<0)return fd;
 int ok=sceIoWrite(fd,line,n)==n&&sceIoSyncByFd(fd,0)>=0;
 int closed=sceIoClose(fd);return ok&&closed>=0?0:-1;
}
static void log_error(int rc){
 if(sceSysmoduleLoadModule(SCE_SYSMODULE_NOTIFICATION_UTIL)<0||sceNotificationUtilBgAppInitialize()<0)return;
 char msg[48];snprintf(msg,sizeof msg,"Tailnet survival log: %08x",(unsigned)rc);SceWChar16 w[0x410/2]={0};
 for(unsigned i=0;i<sizeof msg&&msg[i];i++)w[i]=(unsigned char)msg[i];
 (void)sceNotificationUtilSendNotification(w);
}
int __wrap_main(void){
 unsigned pid=(unsigned)sceKernelGetProcessId();uint64_t stamp=sceKernelGetSystemTimeWide();
 int gate=vtWakeGate();int ticket=-1;
 if(gate<0)goto done;
 ticket=vtBackgroundHandoff(3,0);if(ticket<=0)goto done;
 unsigned first=(unsigned)gate;
 int rc=save(pid,stamp,"before",gate,first);if(rc){log_error(rc);goto done;}
 /* A real wake has a newer event word. Only record after the existing
  * Shell reporter admits that event. No network or driver IO. */
 for(;;){
  sceKernelDelayThread(250000);
  if(vtBackgroundShouldStop()==1)break;
  uint64_t now=sceKernelGetSystemTimeWide();
  if(now<stamp||now-stamp>600000000ULL)break;
  int current=vtWakeGate();unsigned ev=(unsigned)current;
  if(current>=0&&ev>first&&(ev&3u)==2u){
   rc=save(pid,stamp,"after",current,ev);if(rc)log_error(rc);break;
  }
 }
done:
 if(ticket>0)(void)vtBackgroundHandoff(4,(unsigned)ticket);
 return sceAppMgrDestroyAppByAppId(-2);
}
