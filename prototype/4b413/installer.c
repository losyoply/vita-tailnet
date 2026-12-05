/* Conventional user-mode VitaSDK installer. No taiLoadStartKernelModule,
 * no live reload, reboot, arbitrary path operations or credential access. */
#include <stdint.h>
#include <stdio.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/ctrl.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/appmgr.h>
#include <stdarg.h>
#include "debugScreen.h"
static int vt_panel_setup(int state){(void)state;return 0;}
static int setup_log(const char *format,...){
    char b[512];va_list args;va_start(args,format);int n=vsnprintf(b,sizeof b,format,args);va_end(args);
    if(n<0)return n;
    if(n>=(int)sizeof b)n=sizeof b-1;
    int f=sceIoOpen("ux0:data/vt-ui-setup-24-to-25.txt",SCE_O_WRONLY|SCE_O_CREAT|SCE_O_APPEND,0600);
    if(f>=0){(void)sceIoWrite(f,b,n);sceIoClose(f);}
    return n;
}
/* Numeric file log plus the proven foreground debug screen. */
#define REPORT(...) do{setup_log(__VA_ARGS__);psvDebugScreenPrintf(__VA_ARGS__);}while(0)
#include "../4b378/buttons.h"
static unsigned enter,back;
#include "install.h"
#include "payload_meta.h"
static char original[VT_CAP],next[VT_CAP];
static uint8_t reporter[VT_REPORTER_SIZE];
static uint8_t payload[VT_PAYLOAD_SIZE],scratch[VT_PAYLOAD_SIZE>VT_CAP?VT_PAYLOAD_SIZE:VT_CAP];
static int rd(void *v,const char *p,void *b,size_t cap,size_t *n){(void)v;SceIoStat st={0};int r=sceIoGetstat(p,&st);*n=0;if((uint32_t)r==0x80010002u)return 1;/* Hardware has a directory named ux0:tai/config.txt, not an alternate regular config. Preserve it. This exception applies only to the alternate-path check, never a write destination. */if(!r&&!strcmp(p,VT_ALT)&&SCE_S_ISDIR(st.st_mode))return 1;if(r<0||!SCE_S_ISREG(st.st_mode)||st.st_size<0||(uint64_t)st.st_size>cap)return -1;int fd=sceIoOpen(p,SCE_O_RDONLY,0);if(fd<0)return -2;size_t want=(size_t)st.st_size;while(*n<want){r=sceIoRead(fd,(char*)b+*n,want-*n);if(r<=0||r>(int)(want-*n))break;*n+=r;}uint8_t extra=0;int e=sceIoRead(fd,&extra,1),c=sceIoClose(fd);return *n==want&&e==0&&c==0?0:-3;}
static int io_error(const char *stage,int rc){REPORT("%s: 0x%08X\n",stage,(unsigned)rc);return rc?rc:-1;}
/* Same flags as the hardware-proven Vita Translate manager. The standard
 * exclusive-create flag was rejected by Vita storage in that project.
 * Require a missing path immediately before create; never truncate. */
static int create(void *v,const char *p,const void *b,size_t n){(void)v;SceIoStat st={0};int rc=sceIoGetstat(p,&st);if((uint32_t)rc!=0x80010002u)return io_error("create stat",rc);int fd=sceIoOpen(p,SCE_O_WRONLY|SCE_O_CREAT,0666);if(fd<0)return io_error("create open",fd);size_t at=0;while(at<n){int r=sceIoWrite(fd,(const char*)b+at,n-at);if(r<=0||r>(int)(n-at)){io_error("create write",r);break;}at+=r;}int s=sceIoSyncByFd(fd,0),c=sceIoClose(fd);if(s<0)return io_error("create sync",s);if(c<0)return io_error("create close",c);if(at!=n)return io_error("create short",-1);return 0;}
/* Never overwrite a destination. Original config remains recoverable at
 * VT_OLD plus the independently verified VT_BACKUP. No live reload. */
static int move(void *v,const char *a,const char *b){(void)v;SceIoStat st={0};int rc=sceIoGetstat(b,&st);if((uint32_t)rc!=0x80010002u)return io_error("rename dest",rc);rc=sceIoRename(a,b);return rc<0?io_error("rename",rc):0;}
static uint32_t buttons(void){SceCtrlData p={0};if(sceCtrlPeekBufferPositive(0,&p,1)<0)return 0;return p.buttons&(SCE_CTRL_CROSS|SCE_CTRL_CIRCLE);}
static int confirm(void){while(buttons())sceKernelDelayThread(50000);for(;;){sceKernelDelayThread(50000);uint32_t b=buttons();if(b==back)return 0;if(b==enter)return 1;}}
/* Payload is packaged in the signed-by-homebrew VPK. Verify length and
 * compiled checksum against the immutable build artifact before writing. */
static uint32_t crc32(const uint8_t *p,size_t n){uint32_t c=~0u;while(n--){c^=*p++;for(unsigned i=0;i<8;i++)c=(c>>1)^(0xedb88320u&-(c&1u));}return ~c;}
static void finish(int rc){REPORT("\nResult: %d\nPress CROSS or CIRCLE to exit.\n",rc);if(vt_panel_setup(rc?3:2)>=0)(void)confirm();sceKernelExitProcess(rc?1:0);}
int main(void){
 if(psvDebugScreenInit()<0){return 1;}
 enter=vt_enter_button();back=vt_back_button(enter);REPORT("Vita Tailnet Sleep Preview 25 resume probe - core setup\n\n");VInstallIO io={NULL,rd,create,move};size_t n=0,m=0,pn=0,rn=0,z=0;
 if(rd(NULL,VT_ALT,scratch,sizeof scratch,&z)!=1){REPORT("Alternate ux0:tai config exists or cannot be checked.\nNo changes made.\n");finish(VI_ALT);return 1;}
 if(rd(NULL,VT_CONFIG,original,sizeof original,&n)){REPORT("Cannot read ur0:tai/config.txt.\nNo changes made.\n");finish(VI_READ);return 1;}
 int plan=vi_plan(original,n,next,sizeof next,&m);if(plan<0){REPORT("Unsupported or ambiguous plugin configuration.\nNo changes made.\n");finish(VI_PLAN);return 1;}
 if(rd(NULL,"app0:vt_dynamic.skprx",payload,sizeof payload,&pn)||pn!=VT_PAYLOAD_SIZE||crc32(payload,pn)!=VT_PAYLOAD_CRC32){REPORT("Kernel payload verification failed.\nNo changes made.\n");finish(VI_PAYLOAD);return 1;}
 if(rd(NULL,"app0:vt_wake_reporter.suprx",reporter,sizeof reporter,&rn)||rn!=VT_REPORTER_SIZE||crc32(reporter,rn)!=VT_REPORTER_CRC32){REPORT("Reporter payload verification failed.\nNo changes made.\n");finish(VI_PAYLOAD);return 1;}
 if(plan==0){if(!vi_match(&io,VT_TARGET,payload,pn,scratch,sizeof scratch)||!vi_match(&io,VT_REPORTER,reporter,rn,scratch,sizeof scratch)){REPORT("Configured kernel file differs; no overwrite.\n");finish(VI_PAYLOAD);return 1;}
  /* Same verified installed kernel, no configuration write. */
  int rc=0;REPORT("Core already configured. Exit and open Tailnet BG Preview.\n");
  setup_log("Launch returned: 0x%08X\n",(unsigned)rc);
  finish(rc);return rc;
 }
 /* Query the existing interface before any kernel or config write. */
 extern int vt_os_audit(char *,size_t);
 char audit[512]={0};int ar=vt_os_audit(audit,sizeof audit);
 if(ar>0){REPORT("Existing network (read-only):\n%s\n",audit);
  if(rd(NULL,"ux0:data/vt-resident-os-v3bg14.txt",scratch,sizeof scratch,&z)==1){if(create(NULL,"ux0:data/vt-resident-os-v3bg14.txt",audit,(size_t)ar))REPORT("Audit log write failed.\n");}
  else REPORT("Existing audit log preserved.\n");
 }else REPORT("Audit unavailable.\n");
 if(ar<=0||(!strstr(audit,"status=1\n")&&!strstr(audit,"status=2\n"))){REPORT("Network not idle. No changes.\n");finish(VI_RACE);return 1;}
 REPORT("Install Sleep Preview 25 resume probe kernel and kernel-loaded Shell reporter. Update only owned entries.\nBackup: " VT_BACKUP "\nOther plugin entries are preserved.\nA manual reboot is required after success.\n\n%s: Confirm update    %s: Cancel\n",vt_button_name(enter),vt_button_name(back));
 if(vt_panel_setup(0)<0||!confirm())return 0;
 (void)vt_panel_setup(1);
 int rc=vi_install(&io,original,n,next,m,payload,pn,reporter,rn,scratch,sizeof scratch);if(rc==VI_OK){REPORT("\nUpdate verified. Exit, reboot, open app again.\n");finish(0);}else{REPORT("\nUpdate not verified. DO NOT REBOOT yet.\nKeep backup; inspect config in VitaShell.\n");finish(rc);}return rc?1:0;
}
