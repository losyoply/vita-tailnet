/* Fixed numeric test-only telemetry. No commands, keys or peer addresses. */
#include "../4b399/diag.h"
#include "../4b39d/command.h"
#include <psp2/appmgr.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/notificationutil.h>
#include <psp2/sysmodule.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/net/netctl.h>
#include "retry_wait.h"
#include "backoff.h"
extern int _vita_net_init(void),vt_bg_run_session(void),vtBackgroundStatus(void),vtBackgroundHandoff(unsigned,unsigned);
extern int vtBackgroundStartDiagnostic(void),vtBackgroundAuditInfo(void),vtBackgroundShouldStop(void);
extern int vt_export_audit(unsigned,char [96]);
static unsigned stop_reason,retry_transport;
enum {NATIVE_STATUS=35,NATIVE_CLAIM,NATIVE_PREPARE,NATIVE_ACTIVE,NATIVE_STOP,NATIVE_RETURN,NATIVE_FINISH,NATIVE_RUST_FAIL,NATIVE_START_DIAG};
static int sock=-1;static uint32_t pid,seq;static struct sockaddr_in observer;
extern int vt_power_start(void);
extern void vt_power_stop(void);
extern unsigned vt_resume_generation(void);
static unsigned session_power;
extern int vtWakeGate(void);
static int session_wake;
extern int vt_io_generation(int);
int vt_wait_wake_ready(void){
 int r;
 while((r=vtWakeGate())<0){
  /* EAGAIN is the only readiness wait. Fail closed on missing ABI. */
  if(r!=-EAGAIN)return r;
  sceKernelDelayThread(100000);
 }
 return r;
}
/* Acknowledge the kernel's read-only pre-retirement probe. Never
 * advance generation or authorize network I/O in this shadow build. */
extern int vtResumeProbe(void *,uint32_t);
static uint8_t resume_scratch[1024] __attribute__((aligned(4)));
#include "../resident-resume/wake_rendezvous.h"
static void record_only(unsigned,uint32_t);
static int probe_session_wake=-1,probe_attempted_wake=-1;
unsigned vt_session_wake_pending(void){int r=vtWakeGate();return r==-EAGAIN||(r>=0&&r!=session_wake&&r!=probe_attempted_wake);}
unsigned vt_session_wake_changed(void){
 int r=vt_wait_wake_ready();
 if(r<0||r==session_wake)return r<0;
 if(probe_attempted_wake==r)return 1;
 record_only(133,(uint32_t)r);
 uint64_t begin=sceKernelGetSystemTimeWide();int last=EAGAIN;
 for(;;){
  int g=vtWakeGate(),stop=vtBackgroundShouldStop()==1;
  uint64_t at=sceKernelGetSystemTimeWide();int expired=at<begin||at-begin>=45000000u;
  unsigned a=wrv_decide(r,g,EAGAIN,stop,expired);
  if(a==WRV_FAIL){record_only(134,expired?1u:stop?2u:3u);break;}
  if(a==WRV_REBASE){r=g;record_only(135,(uint32_t)r);continue;}
  if(g!=r){sceKernelDelayThread(100000);continue;}
  int rc=vtResumeProbe(resume_scratch,sizeof resume_scratch);last=rc;
  /* A claimed lease must be handled even if a new wake races the
   * return: its mutation checks revoke it, and Done releases it. */
  if(!rc){probe_attempted_wake=r;probe_session_wake=r;record_only(136,(uint32_t)r);return 2;}
  g=vtWakeGate();a=wrv_decide(r,g,rc,vtBackgroundShouldStop()==1,0);
  if(a==WRV_REBASE){r=g;record_only(135,(uint32_t)r);continue;}
  if(a==WRV_FAIL){record_only(137,(uint32_t)rc);break;}
  sceKernelDelayThread(100000);
 }
 record_only(138,(uint32_t)last);probe_attempted_wake=r;return 1;
}
extern int vtResumeProbeDone(uint32_t,unsigned,unsigned);
int vt_session_probe_done(unsigned checked,unsigned healthy){
 int r=probe_session_wake;probe_session_wake=-1;
 return r<0||vtWakeGate()!=r?-ESTALE:vtResumeProbeDone((uint32_t)r,checked,healthy);
}

/* Main thread supplies the same validated scratch for kernel readback. */
int vt_session_network_verified(void){
 int r=probe_session_wake;if(r<0)return 0;
 for(unsigned i=0;i<30&&vtWakeGate()==r;i++){
  int rc=vtResumeProbe(resume_scratch,sizeof resume_scratch);
  if(rc==1)return 1;
  if(rc!=EAGAIN)return 0;
  sceKernelDelayThread(100000);
 }
 return 0;
}
int vt_session_probe_event(void){return probe_session_wake;}
#include "../resident-resume/resume_commit.h"
extern int vtResumeChannel(uint32_t,unsigned,void *,uint32_t);
int vt_session_transport_live(uint32_t w){return vtWakeGate()==(int)w&&!vtResumeChannel(w,RC_CHECK,NULL,0);}
int vt_session_transport_begin(uint32_t w){
 if(!vt_session_transport_live(w))return 0;
 if(sock>=0){close(sock);sock=-1;}
 return vt_io_generation((int)w)&&vt_session_transport_live(w);
}
int vt_session_transport_abort(uint32_t w){return vtResumeChannel(w,RC_ABORT,NULL,0);}
int vt_session_transport_commit(uint32_t w){
 if(!vt_session_transport_live(w)||vtResumeChannel(w,RC_ACCEPT,resume_scratch,sizeof resume_scratch))return 0;
 for(unsigned i=0;i<150&&vtWakeGate()==(int)w;i++){
  int rc=vtResumeChannel(w,RC_STATUS,NULL,0);
  if(!rc){session_wake=(int)w;probe_session_wake=-1;session_power=vt_resume_generation();sock=socket(AF_INET,SOCK_DGRAM,0);return 1;}
  if(rc!=EAGAIN)break;
  sceKernelDelayThread(100000);
 }return 0;
}
unsigned vt_session_power_changed(void){return vt_resume_generation()!=session_power;}
/* Separate observer socket and synthetic diagnostic sender id, not
 * mixed with the owner thread's sequence or ring. */
void vt_power_observe(unsigned seq,unsigned stage,unsigned value,unsigned context){
 (void)context;static int fd=-1;if(fd<0)fd=socket(AF_INET,SOCK_DGRAM,0);
 if(fd>=0){BGMessage m={BG_MAGIC,pid|0x80000000u,seq,stage,value};
  (void)sendto(fd,&m,sizeof m,MSG_DONTWAIT,(struct sockaddr*)&observer,sizeof observer);
 }
}
/* Ring preserves the latest numeric events without active-loop disk IO.
 * Best effort exit write, after handoff; never used for authorization. */
#define DIAG_RING 128
typedef struct {unsigned seq,stage,value;uint64_t us;} ExitEvent;
static ExitEvent events[DIAG_RING];
static void record_only(unsigned stage,uint32_t v){
 if(!stage)return;
 ++seq;events[(seq-1)%DIAG_RING]=(ExitEvent){seq,stage,v,sceKernelGetSystemTimeWide()};
}
static void report(unsigned stage,uint32_t v){
 if(!stage)return;
 record_only(stage,v);
 if(sock>=0&&vtWakeGate()>=0){BGMessage m={BG_MAGIC,pid,seq,stage,v};(void)sendto(sock,&m,sizeof m,MSG_DONTWAIT,(struct sockaddr*)&observer,sizeof observer);}
}
static int save_exit(void){
 char path[96],line[100];SceIoStat st={0};
 uint64_t stamp=sceKernelGetSystemTimeWide();
 snprintf(path,sizeof path,"ux0:data/vita-tailnet/vt-bg-exit-%016llx-%08x.txt",(unsigned long long)stamp,pid);
 if((uint32_t)sceIoGetstat(path,&st)!=0x80010002u)return -1;
 int fd=sceIoOpen(path,SCE_O_RDWR|SCE_O_CREAT,0777);if(fd<0)return fd;
 unsigned n=seq<DIAG_RING?seq:DIAG_RING,first=seq-n;int ok=1;
 for(unsigned i=0;i<n;i++){
  ExitEvent e=events[(first+i)%DIAG_RING];
  int len=snprintf(line,sizeof line,"%u %llu %u %08x\n",e.seq,(unsigned long long)e.us,e.stage,e.value);
  if(len<=0||len>=(int)sizeof line||sceIoWrite(fd,line,len)!=len){ok=0;break;}
 }
 int sync=sceIoSyncByFd(fd,0),close_rc=sceIoClose(fd);
 return ok&&sync>=0&&close_rc>=0?0:-2;
}
static void failure(const char *what,int rc){if(sceSysmoduleLoadModule(SCE_SYSMODULE_NOTIFICATION_UTIL)<0||sceNotificationUtilBgAppInitialize()<0)return;char b[64];snprintf(b,sizeof b,"Tailnet BG: %s %08x",what,(unsigned)rc);SceWChar16 w[0x410/2]={0};for(unsigned i=0;i<62&&b[i];i++)w[i]=(unsigned char)b[i];(void)sceNotificationUtilSendNotification(w);}
int vt_bg_record(const uint8_t *p,uint32_t n){if(!p||!n||n>1024)return -1;uint32_t v=0;unsigned s=bg_stage(p,n,&v);
 if(bg_prefix(p,n,"BG_NATIVE_PREPARING"))s=NATIVE_PREPARE;
 else if(bg_prefix(p,n,"BG_NATIVE_ACTIVE"))s=NATIVE_ACTIVE;
 else if(bg_prefix(p,n,"BG_NATIVE_STOPPING"))s=NATIVE_STOP;
 else if(bg_prefix(p,n,"BG_RUST_FAILED"))s=NATIVE_RUST_FAIL;
 report(s,v);return 0;}
void vt_test_direct_report(uint32_t stage,uint32_t value){if(stage==92)stop_reason=value;if(stage==98)retry_transport=value;if(stage>=52&&(stage<=92||stage==97||stage==98||stage==102||stage==111||(stage>=126&&stage<=132)))report(stage,value);}
int main(void){
 pid=(uint32_t)sceKernelGetProcessId();int rc=vt_wait_wake_ready();
 /* Give the already-installed reporter a bounded startup window.
  * Never open a network socket if the reporter has not authenticated. */
 for(unsigned i=0;rc==-ENODEV&&i<50;i++){
  sceKernelDelayThread(100000);rc=vt_wait_wake_ready();
 }
 if(rc<0){failure("wake reporter",rc);goto done;}if(!vt_io_generation(rc)){rc=-EBUSY;failure("thread epoch",rc);goto done;}rc=_vita_net_init();if(rc){failure("net init",rc);goto done;}
 sock=socket(AF_INET,SOCK_DGRAM,0);if(sock<0){failure("socket",errno);goto done;}
 observer.sin_len=sizeof observer;observer.sin_family=AF_INET;observer.sin_port=htons(49377);observer.sin_addr.s_addr=htonl(0xc0a832f1u);
 report(BG_C,0);report(NATIVE_STATUS,(uint32_t)vtBackgroundStatus());
 int ticket=vtBackgroundHandoff(3,0);report(NATIVE_CLAIM,(uint32_t)ticket);
 if(ticket<=0){failure("claim",ticket);goto done;}
 report(110,0); /* kernel system-event gate replaces RTC observer */
 RetryBackoff backoff={0};
 for(unsigned round=0;round<32766u;round++){
  uint64_t started=sceKernelGetSystemTimeWide();
  session_wake=vt_wait_wake_ready();if(session_wake<0)break;if(!vt_io_generation(session_wake)){rc=-EBUSY;failure("old worker",rc);report(112,(uint32_t)rc);break;}session_power=vt_resume_generation();
  stop_reason=retry_transport=0;rc=vt_bg_run_session();report(NATIVE_RETURN,(uint32_t)rc);report(NATIVE_START_DIAG,(uint32_t)vtBackgroundStartDiagnostic());
  if(!((!rc&&stop_reason==2)||(rc&&retry_transport==1&&stop_reason==3)))break;
  uint64_t delay=retry_delay(&backoff,started,sceKernelGetSystemTimeWide());if(delay==UINT64_MAX)break;
  uint32_t raw=(uint32_t)vtBackgroundStatus();
  if(!bc_valid(raw)||bc_state(raw)!=BS_RESTORED||!bc_epoch(raw)||bc_epoch(raw)>=BC_MAX-1u)break;
  int permit=vtBackgroundHandoff(5,(unsigned)ticket);report(93,(uint32_t)permit);if(permit)break;
  char path[96]={0};int pending=vtBackgroundAuditInfo();
  int exported=pending>0?vt_export_audit(bc_epoch(raw),path):pending;
  report(94,(uint32_t)exported);if(exported)break;
  /* The new kernel independently verifies the exact epoch's audit ACK
   * and consumes the one-shot permit during the next native start. */
  RetryWait wait={0};wait.begin=wait.last=sceKernelGetSystemTimeWide();
  report(100,1);report(105,(uint32_t)(delay/1000u));int decision=RW_WAIT;
  int prev_state=-2,prev_net=0x7fffffff;uint64_t diag_at=wait.begin;
  while(decision==RW_WAIT){
   sceKernelDelayThread(500000);
   uint32_t observed=(uint32_t)vtBackgroundStatus();
   int state=-1,net=-1;if(vt_wait_wake_ready()>=0)net=sceNetCtlInetGetState(&state);
   uint64_t t=sceKernelGetSystemTimeWide();int stop=vtBackgroundShouldStop();
   if(net!=prev_net||state!=prev_state||t-diag_at>=30000000u){
    report(103,(uint32_t)net);report(104,(uint32_t)state);
    prev_net=net;prev_state=state;diag_at=t;
   }
   decision=rw_step(&wait,t,observed==raw,stop!=0,net>=0&&state==3&&retry_delay_ready(wait.begin,t,delay));
  }
  report(101,(uint32_t)decision);if(decision!=RW_READY)break;
  report(95,round+1);
 }
 int finish=vtBackgroundHandoff(4,(unsigned)ticket);report(NATIVE_FINISH,(uint32_t)finish);report(NATIVE_STATUS,(uint32_t)vtBackgroundStatus());
 for(unsigned i=0;i<3;i++){report(BG_EXIT,(uint32_t)rc);sceKernelDelayThread(100000);}
done:(void)vt_wait_wake_ready();vt_power_stop();if(seq){int saved=save_exit();report(96,(uint32_t)saved);}if(sock>=0)close(sock);return sceAppMgrDestroyAppByAppId(-2);
}
