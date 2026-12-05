#ifndef VT_LOGIN_CONTROLLER_H
#define VT_LOGIN_CONTROLLER_H
/* Included only by the isolated background login candidate, after the
 * existing watchdog definitions. No native attach or route operation here. */
#include "login-worker.h"
#include "../release-ui/login-files.h"
#include <psp2/net/netctl.h>
enum { VL_RUN_PROMOTE=1,VL_RUN_STOP=0,VL_RUN_UNCERTAIN=-1 };
static struct {VLoginCommand command;VLoginStatus status;uint64_t deadline;int gate;unsigned active,cancelled,saw_qr,lock;} vlc;
static void vlc_lock(void){while(__atomic_exchange_n(&vlc.lock,1,__ATOMIC_ACQUIRE))sceKernelDelayThread(1000);}
static void vlc_unlock(void){__atomic_store_n(&vlc.lock,0,__ATOMIC_RELEASE);}
static void vlc_log(const char *key,int rc){char b[96];int n=snprintf(b,sizeof b,"%s=%d\n",key,rc);int f=sceIoOpen(VT_UI_LOG,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_APPEND,0666);if(f>=0){if(n>0&&n<(int)sizeof b)sceIoWrite(f,b,n);sceIoClose(f);}}
static uint64_t vlc_now(void){return sceKernelGetSystemTimeWide();}
static int vlc_publish_locked(unsigned phase){
 if(vlc.status.seq==UINT64_MAX)return 0;
 vlc.status.session=vlc.command.session;vlc.status.seq++;vlc.status.stamp=vlc_now();vlc.status.phase=phase;
 if(phase!=VL_QR){vlc.status.side=0;memset(vlc.status.qr,0,sizeof vlc.status.qr);memset(vlc.status.url,0,sizeof vlc.status.url);}
 /* ux0 FAT does not provide Unix owner-only permissions. The hardware
  * rejected 0600 with EINVAL; use the established Vita creation mode.
  * This challenge is local/transient, never a diagnostic attachment. */
 vl_seal(&vlc.status);int rc=vl_write_file_rc(VL_STATUS_PATH,&vlc.status,sizeof vlc.status,0666);if(rc<0)vlc_log("login_status_write",rc);else if(phase==VL_QR&&vlc.status.seq<16)vlc_log("login_qr_published",1);return rc==0;
}
static int vlc_live(void *ctx){(void)ctx;return !__atomic_load_n(&vlc.cancelled,__ATOMIC_ACQUIRE)&&vtWakeGate()==vlc.gate&&vtBackgroundShouldStop()!=1&&vlc_now()<vlc.deadline;}
static int vlc_publish(void *ctx,uint32_t phase,const uint8_t *bits,uint32_t side,const char *url,uint32_t len){
 (void)ctx;if(!vlc_live(NULL))return -1;vlc_lock();int ok=0;
 if(!vlc.cancelled&&vlc.active){if(phase==VL_WAIT&&!bits&&!side&&!url&&!len)ok=vlc_publish_locked(VL_WAIT);
  else if(phase==VL_QR&&bits&&url&&len>0&&len<VT_LOGIN_URL_BYTES&&side>=21&&side<=VT_LOGIN_MAX_SIDE&&(side-21)%4==0){
   vlc.status.side=side;memcpy(vlc.status.qr,bits,sizeof vlc.status.qr);memset(vlc.status.url,0,sizeof vlc.status.url);memcpy(vlc.status.url,url,len);vlc.saw_qr=1;
   if(vl_url_valid(vlc.status.url)){ok=vlc_publish_locked(VL_QR);}
  }}
 if(!ok)__atomic_store_n(&vlc.cancelled,1,__ATOMIC_RELEASE);
 vlc_unlock();return ok?0:-1;
}
/* Observer refreshes only login IPC, not VPN leases. A long poll is
 * legitimate until the absolute login deadline. On cancellation, reuse
 * the existing exact-descriptor abort observer; never fake retirement. */
static void vt_login_observe(void){
 vlc_lock();if(!vlc.active){vlc_unlock();return;}
 uint64_t now=vlc_now();VLoginCommand c={0};int gate=vtWakeIoGate();
 if(vl_read_file(VL_COMMAND_PATH,&c,sizeof c)&&vl_next(&c,&vlc.command,now)&&c.action==VLC_CANCEL){vlc.command=c;__atomic_store_n(&vlc.cancelled,1,__ATOMIC_RELEASE);}
 if(!now||now>=vlc.deadline||(gate>=0&&gate!=vlc.gate))__atomic_store_n(&vlc.cancelled,1,__ATOMIC_RELEASE);
 if(vlc.cancelled){if(vlc.status.phase!=VL_CANCELLING||now-vlc.status.stamp>=1000000ull)(void)vlc_publish_locked(VL_CANCELLING);}
 else if(now-vlc.status.stamp>=1000000ull&&!vlc_publish_locked(vlc.status.phase))__atomic_store_n(&vlc.cancelled,1,__ATOMIC_RELEASE);
 w92_lock();if(w92.armed&&w92.session==0x7fffffffu){if(vlc.cancelled)w92.trip=1;else w92_progress(&w92,w92.session,w92.gate,w92_ms());}w92_unlock();
 vlc_unlock();
}
static int vlc_terminal(unsigned phase){vlc_lock();int ok=vlc_publish_locked(phase);vlc_unlock();return ok;}
static int vlc_run(unsigned ticket,int gate){
 VLoginCommand first={0};uint64_t now=vlc_now();
 if(!vl_read_file(VL_INITIAL_PATH,&first,sizeof first)||!vl_initial(&first,ticket,now)){vlc_log("login_initial_refused",1);return VL_RUN_STOP;}
 vlc.command=first;vlc.gate=gate;vlc.deadline=now+190000000ull;
#ifndef VT_LOGIN_COLD_PREPARE
 if(first.action==VLC_SIGNOUT){(void)vlc_terminal(VL_REBOOT_REQUIRED);return VL_RUN_STOP;}
#else
 if(first.action==VLC_SIGNOUT&&ticket!=1){(void)vlc_terminal(VL_REBOOT_REQUIRED);return VL_RUN_STOP;}
#endif
 VLoginCommand early={0};if(vl_read_file(VL_COMMAND_PATH,&early,sizeof early)&&vl_next(&early,&first,now)&&early.action==VLC_CANCEL){vlc.command=early;(void)vlc_terminal(VL_CANCELLED);return VL_RUN_STOP;}
 int state=-1,net=sceNetCtlInetGetState(&state);vlc_log("login_network_rc",net);vlc_log("login_network_state",state);
 if(net<0||state!=3){(void)vlc_terminal(VL_FAILED);return VL_RUN_STOP;}
#ifdef VT_LOGIN_COLD_PREPARE
 /* First claimed child only; no native module loaded by this process yet.
  * On uncertainty, never enter fixture or pretend ownership is retired. */
 int prepared=vt_cold_prepare(ticket,gate,first.session);vlc_log("cold_start_prepared",prepared);
 if(!prepared){(void)vlc_terminal(VL_UNCERTAIN);return VL_RUN_STOP;}
 if(first.action==VLC_SIGNOUT){int signed_out=vt_local_signout(ticket,gate);vlc_log("local_signout",signed_out);(void)vlc_terminal(signed_out?VL_SIGNED_OUT:VL_FAILED);return VL_RUN_STOP;}
#endif
 if(!vlc_terminal(VL_WAIT)||!w92_start(0x7fffffffu,gate)){(void)vlc_terminal(VL_FAILED);return VL_RUN_STOP;}
 vlc_lock();vlc.active=1;vlc_unlock();
 int result=vt_bg_login_enroll(NULL,vlc_publish,vlc_live);vlc_log("login_worker_result",result);
 vlc_lock();vlc.active=0;unsigned cancelled=vlc.cancelled;vlc_unlock();w92_stop(0x7fffffffu);
 /* Wait only for exact I/O/thread retirement, not for an arbitrary delay.
  * A later awake epoch is allowed; no network access while suspended. */
 int retired=0,newgate=vtWakeGate();for(unsigned i=0;i<25;i++){newgate=vtWakeGate();if(newgate>=0&&vt_io_generation(newgate)){retired=1;break;}sceKernelDelayThread(100000);}
 vlc_log("login_io_retired",retired);
 if(!retired){(void)vlc_terminal(VL_UNCERTAIN);return VL_RUN_UNCERTAIN;}
 if(cancelled||result==-2){(void)vlc_terminal(VL_CANCELLED);return VL_RUN_STOP;}
 if(result!=0){(void)vlc_terminal(VL_FAILED);return VL_RUN_STOP;}
 if(!vlc_terminal(VL_AUTHORIZED))return VL_RUN_STOP;
 /* Explicit initial service request with an already authorized identity
  * may proceed; an interactive QR login always needs separate consent. */
 int promote=first.action==VLC_OPEN_SERVICE&&!vlc.saw_qr;
 uint64_t parked=vlc_now();for(;;){
  now=vlc_now();newgate=vtWakeGate();if(vtBackgroundShouldStop()==1||now-parked>=300000000ull){(void)vlc_terminal(VL_CANCELLED);return VL_RUN_STOP;}
  VLoginCommand c={0};if(vl_read_file(VL_COMMAND_PATH,&c,sizeof c)&&vl_next(&c,&vlc.command,now)){vlc.command=c;if(c.action==VLC_CANCEL){(void)vlc_terminal(VL_CANCELLED);return VL_RUN_STOP;}if(c.action==VLC_PROMOTE)promote=1;}
  if(promote&&newgate>=0){if(newgate!=vlc.gate){if(!vt_io_generation(newgate)){(void)vlc_terminal(VL_UNCERTAIN);return VL_RUN_UNCERTAIN;}}supervisor.shell_epoch=newgate;return vlc_terminal(VL_SERVICE)?VL_RUN_PROMOTE:VL_RUN_STOP;}
  if(now-vlc.status.stamp>=1000000ull&&!vlc_terminal(VL_AUTHORIZED))return VL_RUN_STOP;
  sceKernelDelayThread(250000);
 }
}
#endif
