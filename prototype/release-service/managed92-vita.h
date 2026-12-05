/* CPU-only observer thread, separate from Rust I/O and the kernel owner.
 * No net calls, route mutation, lease renewal, or access to credentials.
 * Cooperative cancellation deliberately leaves cleanup admission intact. */
#include "managed92-watchdog.h"
static W92 w92;
static unsigned w92_lock_word;
static SceUID w92_tid=-1;
extern int vtWakeIoGate(void);
static void w92_lock(void){while(__atomic_exchange_n(&w92_lock_word,1,__ATOMIC_ACQUIRE))sceKernelDelayThread(1000);}
static void w92_unlock(void){__atomic_store_n(&w92_lock_word,0,__ATOMIC_RELEASE);}
static uint32_t w92_ms(void){return (uint32_t)(sceKernelGetSystemTimeWide()/1000ull);}
static int w92_thread(SceSize n,void *arg){(void)n;(void)arg;for(;;){
 sceKernelDelayThread(250000);int gate=vtWakeIoGate();uint32_t now=w92_ms(),serial=0;
 w92_lock();if(w92_observe(&w92,gate,now))serial=w92.session;w92_unlock();
 if(serial){SceUID fd=sceIoOpen("ux0:data/vita-tailnet-watchdog-92.txt",SCE_O_WRONLY|SCE_O_CREAT|SCE_O_APPEND,0600);if(fd>=0){record(fd,"cooperative_cancel_serial",serial);sceIoClose(fd);}}
 }return 0;}
static int w92_start(uint32_t session,int gate){
 if(w92_tid<0){SceUID t=sceKernelCreateThread("vt_watchdog92",w92_thread,0x70,0x4000,0,0,NULL);if(t<0)return 0;if(sceKernelStartThread(t,0,NULL)<0){sceKernelDeleteThread(t);return 0;}w92_tid=t;}
 w92_lock();w92_arm(&w92,session,gate,w92_ms());w92_unlock();return 1;
}
static void w92_stop(uint32_t session){w92_lock();w92_disarm(&w92,session);w92_unlock();}
void vt92_progress(void){w92_lock();w92_progress(&w92,w92.session,w92.gate,w92_ms());w92_unlock();}
int vt92_cancelled(void){w92_lock();int r=w92_cancelled(&w92,w92.session);w92_unlock();return r;}
