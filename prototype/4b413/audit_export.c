/* Foreground only; export the sealed numeric audit, verify exact readback,
 * then acknowledge. On failure retain RAM and do not permit reconnect. */
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/threadmgr.h>
#include "../4b3aa/audit.h"
extern int vtBackgroundAuditInfo(void),vtBackgroundAuditRead(unsigned,unsigned,void *,unsigned),vtBackgroundAuditAck(unsigned);
int vt_export_audit(unsigned epoch,char path[96]){
 int n=vtBackgroundAuditInfo();if(!epoch||n<=0||n>MA_CAP)return -1;
 SceIoStat st={0};uint64_t now=sceKernelGetSystemTimeWide();
 for(unsigned i=0;i<16;i++,now++){
  snprintf(path,96,"ux0:data/vita-tailnet/vt-bg-audit-%016llx-%u.txt",(unsigned long long)now,epoch);
  int rc=sceIoGetstat(path,&st);if((uint32_t)rc==0x80010002u)break;
  if(rc<0||i==15)return -2;
 }
 /* Vita filesystem does not consistently support O_EXCL. A unique
  * generated name and absence check precede creation; never truncate. */
 int fd=sceIoOpen(path,SCE_O_RDWR|SCE_O_CREAT,0777);if(fd<0)return fd;
 static uint8_t b[1024] __attribute__((aligned(4))),r[1024];unsigned at=0;int ok=1;
 while(at<(unsigned)n){unsigned want=(unsigned)n-at;if(want>sizeof b)want=sizeof b;
  if(vtBackgroundAuditRead(epoch,at,b,want)!=(int)want||sceIoWrite(fd,b,want)!=(int)want){ok=0;break;}at+=want;}
 int sync=sceIoSyncByFd(fd,0),close=sceIoClose(fd);if(sync<0||close<0||!ok)return -3;
 fd=sceIoOpen(path,SCE_O_RDONLY,0777);if(fd<0)return fd;
 for(at=0;at<(unsigned)n;){unsigned want=(unsigned)n-at;if(want>sizeof b)want=sizeof b;
  if(vtBackgroundAuditRead(epoch,at,b,want)!=(int)want||sceIoRead(fd,r,want)!=(int)want||memcmp(b,r,want)){ok=0;break;}at+=want;}
 if(sceIoRead(fd,r,1)!=0)ok=0;
 if(sceIoClose(fd)<0||!ok)return -4;
 return vtBackgroundAuditAck(epoch);
}
