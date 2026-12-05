/* Separate abort observer. Never renew a stalled lease or touch routes. */
#include "managed92-watchdog.h"
#include "../release-ui/data-layout.h"
static W92 w92;
static unsigned w92_lock_word;
static SceUID w92_tid=-1;
extern int vtWakeIoGate(void),vt93_arm_abort(uint32_t,int);
extern void vt93_disarm_abort(uint32_t),vt93_abort_poll(uint32_t,int);
static void w92_lock(void){while(__atomic_exchange_n(&w92_lock_word,1,__ATOMIC_ACQUIRE))sceKernelDelayThread(1000);}
static void w92_unlock(void){__atomic_store_n(&w92_lock_word,0,__ATOMIC_RELEASE);}
static uint32_t w92_ms(void){return (uint32_t)(sceKernelGetSystemTimeWide()/1000ull);}
#ifdef VT_LOGIN_ENROLLMENT
/* Only the isolated login-capable build uses this hook. Enrollment has
 * its own absolute deadline; a normal HTTP long poll is not a VPN stall. */
static void vt_login_observe(void);
#endif
static int w92_thread(SceSize n,void *arg){(void)n;(void)arg;for(;;){
 sceKernelDelayThread(250000);
#ifdef VT_LOGIN_ENROLLMENT
 vt_login_observe();
#endif
 int gate=vtWakeIoGate();uint32_t now=w92_ms(),serial=0;unsigned first=0;
 w92_lock();first=w92_observe(&w92,gate,now);if(w92.armed&&gate>w92.gate&&!w92.trip){w92.trip=1;first=1;}if(w92.armed&&w92.trip&&gate>=w92.gate)serial=w92.session;w92_unlock();
 if(first){SceUID fd=sceIoOpen(VT_RUNTIME("vita-tailnet-watchdog-93.txt"),SCE_O_WRONLY|SCE_O_CREAT|SCE_O_APPEND,0666);if(fd>=0){record(fd,"cancel_serial",serial);sceIoClose(fd);}}
 if(serial)vt93_abort_poll(serial,gate);
 }return 0;}
static int w92_start(uint32_t session,int gate){if(w92_tid<0){SceUID t=sceKernelCreateThread("vt_watchdog93",w92_thread,0x70,0x4000,0,0,NULL);if(t<0)return 0;if(sceKernelStartThread(t,0,NULL)<0){sceKernelDeleteThread(t);return 0;}w92_tid=t;}if(!vt93_arm_abort(session,gate))return 0;w92_lock();w92_arm(&w92,session,gate,w92_ms());w92_unlock();return 1;}
static void w92_stop(uint32_t session){w92_lock();w92_disarm(&w92,session);w92_unlock();vt93_disarm_abort(session);}
void vt92_progress(void){w92_lock();w92_progress(&w92,w92.session,w92.gate,w92_ms());w92_unlock();}
int vt92_cancelled(void){w92_lock();int r=w92_cancelled(&w92,w92.session);w92_unlock();return r;}
#ifdef VT_BG93_FAULT_TEST
/* Test build only. Explicit one-shot marker, removed before any injection.
 * Own loopback UDP socket, no peer traffic or route mutation. The main
 * owner really blocks; the independent watchdog must abort and unwind it. */
static void vt93_fault_test(SceUID out){
 static unsigned done;static uint32_t last;if(done)return;uint32_t now=w92_ms();if(last&&now-last<1000)return;last=now;
 const char *path="ux0:data/vita-tailnet-fault-93.once";char b[20]={0};
 int f=sceIoOpen(path,SCE_O_RDONLY,0);if(f<0)return;int n=sceIoRead(f,b,sizeof b);sceIoClose(f);
 if(n!=15||memcmp(b,"VT93-FAULT-ONCE",15)||sceIoRemove(path)<0)return;
 done=1;if(out<0||!record(out,"fault_trigger_consumed",1))return;
 int s=sceNetSocket("vt93_fault",SCE_NET_AF_INET,SCE_NET_SOCK_DGRAM,0);record(out,"fault_socket",s);if(s<0)return;
 SceNetSockaddrIn addr={0};addr.sin_len=sizeof addr;addr.sin_family=SCE_NET_AF_INET;addr.sin_addr.s_addr=sceNetHtonl(0x7f000001u);
 int timeout=35000000;int r=sceNetBind(s,(SceNetSockaddr*)&addr,sizeof addr);if(!r)r=sceNetSetsockopt(s,SCE_NET_SOL_SOCKET,SCE_NET_SO_RCVTIMEO,&timeout,sizeof timeout);record(out,"fault_setup_rc",r);
 if(!r){uint64_t t=sceKernelGetSystemTimeWide();record(out,"fault_wait_begin",1);sceIoSyncByFd(out,0);r=sceNetRecv(s,b,sizeof b,0);record(out,"fault_wait_rc",r);record(out,"fault_wait_us",(uint32_t)(sceKernelGetSystemTimeWide()-t));record(out,"fault_cancelled",vt92_cancelled());}
 record(out,"fault_close_rc",sceNetSocketClose(s));sceIoSyncByFd(out,0);
}
#endif
