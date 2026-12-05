#ifndef VT_RELEASE_PARENT_H
#define VT_RELEASE_PARENT_H
/* Explicit user actions only. Keep the verified kernel handoff protocol. */
#include <psp2/appmgr.h>
#include <psp2/bgapputil.h>
#include <psp2/sysmodule.h>
#include <psp2/kernel/modulemgr.h>
#include "core-api.h"
#include "../4b39d/command.h"
#include "../4b39f/handoff.h"
#include "login-files.h"
#include "layout-dirs.h"
#ifdef VT_SERVICE_CLI
#include "manual-start-policy.h"
static uint64_t rc_manual_began,rc_manual_poll_at;
static unsigned rc_manual_stopping;
#endif
static int rc_launch_fault;
/* One mount handle per foreground parent incarnation. The lifecycle probe
 * lost app0 after closing its first launch handle. Do not reopen per start. */
static SceUID rc_mount_handle=-1;
static int rc_mount_hold(void){
 if(rc_mount_handle>=0)return 1;
 rc_mount_handle=sceIoOpen("app0:dummy.dat",SCE_O_RDONLY,0);
 if(rc_mount_handle<0){screen_log("login_mount",rc_mount_handle);return 0;}return 1;
}
extern int vt_install_core(void);
static RcCoreApi rc_api;
#ifdef VT_SIMPLE_OWNER
#include "../service-lifecycle/manager-entry.h"
#endif
static int rc_api_attempted;
static VLoginCommand rc_login_command;
static VLoginStatus rc_login_status;
static uint64_t rc_login_poll_at,rc_login_seen;
static unsigned rc_login_modal,rc_login_revision,rc_login_cancelled,rc_login_promoting;
static int rc_present(const char *p){SceIoStat st={0};return sceIoGetstat(p,&st)>=0&&SCE_S_ISREG(st.st_mode);}
static int rc_core_installed(void){return rc_present("ur0:tai/vt-tailnet-native-v3bg25.skprx");}
static int rc_core_ready(void){
 if(!rc_core_installed())return 0;
 if(!rc_api_attempted){rc_api_attempted=1;if(sceSysmoduleLoadModule(SCE_SYSMODULE_BG_APP_UTIL)<0)return 0;RcCoreApi *p=&rc_api;int status=-1;
#ifdef VT_SERVICE_CLI
 SceUID id=sceKernelLoadStartModule("app0:vt_ui_restart_api.suprx",sizeof p,&p,0,NULL,&status);
#else
 SceUID id=sceKernelLoadStartModule("app0:vt_ui_core_api.suprx",sizeof p,&p,0,NULL,&status);
#endif
 screen_log("core_bridge_load",id);screen_log("core_bridge_status",status);if(id<0||status||!rc_api.status||!rc_api.launch_state||!rc_api.handoff||!rc_api.audit||!rc_api.start_bg
#ifdef VT_SERVICE_CLI
 ||!rc_api.request_stop||!rc_api.reap
#endif
 )memset(&rc_api,0,sizeof rc_api);}
 return rc_api.status&&bc_valid((uint32_t)rc_api.status());
}
static void rc_login_set(unsigned phase){if(rc_login_status.phase==phase&&phase!=VL_QR)return;rc_login_status.phase=phase;rc_login_status.side=0;memset(rc_login_status.qr,0,sizeof rc_login_status.qr);memset(rc_login_status.url,0,sizeof rc_login_status.url);rc_login_revision++;}
static void rc_login_show(const VLoginCommand *c){rc_login_command=*c;memset(&rc_login_status,0,sizeof rc_login_status);rc_login_status.session=c->session;rc_login_status.phase=VL_WAIT;rc_login_cancelled=c->action==VLC_CANCEL;rc_login_promoting=c->action==VLC_PROMOTE;rc_login_modal=1;rc_login_seen=sceKernelGetSystemTimeWide();rc_login_poll_at=0;rc_login_revision++;}
static void rc_login_poll(void){
 if(!rc_login_modal)return;
 if(rc_login_command.action==VLC_SIGNOUT&&rc_login_status.phase==VL_SIGNED_OUT&&rc_api.launch_state&&rc_api.launch_state()==LH_IDLE){live_reset_account();rc_login_modal=0;rc_login_revision++;message=16;return;}
 uint64_t now=sceKernelGetSystemTimeWide();if(now-rc_login_poll_at<250000ull)return;rc_login_poll_at=now;
 VLoginStatus s={0};if(vl_read_file(VL_STATUS_PATH,&s,sizeof s)&&vl_valid(&s,rc_login_command.session,rc_login_status.seq,now)){
  rc_login_seen=now;int changed=s.phase!=rc_login_status.phase||s.side!=rc_login_status.side||memcmp(s.qr,rc_login_status.qr,sizeof s.qr)||memcmp(s.url,rc_login_status.url,sizeof s.url);
  if(rc_login_cancelled&&(s.phase==VL_WAIT||s.phase==VL_QR||s.phase==VL_AUTHORIZED)){rc_login_status.seq=s.seq;return;}
  if(rc_login_promoting&&s.phase==VL_AUTHORIZED){rc_login_status.seq=s.seq;return;}
  rc_login_status=s;if(changed)rc_login_revision++;
  if(s.phase==VL_SERVICE){rc_login_modal=0;rc_login_revision++;message=8;}
  if(rc_login_command.action==VLC_SIGNOUT&&s.phase==VL_SIGNED_OUT){live_reset_account();}
 }else if((rc_login_status.phase==VL_WAIT||rc_login_status.phase==VL_QR||rc_login_status.phase==VL_AUTHORIZED||rc_login_status.phase==VL_CANCELLING)&&now-rc_login_seen>5000000ull){
  /* Hide expired authorization material immediately. Never infer success. */
  if(rc_login_status.phase==VL_QR||rc_login_status.phase==VL_AUTHORIZED)rc_login_set(VL_WAIT);
  int launch=rc_api.launch_state?rc_api.launch_state():-1;
  if(now-rc_login_seen>15000000ull&&launch==LH_READY){screen_log("login_child_not_claimed",launch);rc_login_set(VL_UNCERTAIN);}
  else if(now-rc_login_seen>15000000ull&&launch==LH_IDLE)rc_login_set(rc_login_cancelled?VL_CANCELLED:VL_FAILED);
  else if(now-rc_login_seen>210000000ull)rc_login_set(VL_UNCERTAIN);
 }
 memset(&s,0,sizeof s);
}
static int rc_login_resume(void){
 VLoginCommand c={0},a={0};uint64_t now=sceKernelGetSystemTimeWide();if(!vl_read_file(VL_INITIAL_PATH,&c,sizeof c)||!vl_command_valid(&c,now)||!rc_core_ready())return 0;
 int launch=rc_api.launch_state();if(launch!=LH_CHILD&&!(c.action==VLC_SIGNOUT&&launch==LH_READY&&now-c.stamp<=15000000ull))return 0;
 if(vl_read_file(VL_COMMAND_PATH,&a,sizeof a)&&vl_command_valid(&a,now)&&a.session==c.session&&a.ticket==c.ticket&&a.seq>c.seq)c=a;
 VLoginStatus s={0};int valid=vl_read_file(VL_STATUS_PATH,&s,sizeof s)&&vl_valid(&s,c.session,0,now);
 if(valid&&s.phase==VL_SERVICE)return 0;
 if(!valid&&(now-c.stamp>15000000ull||c.seq!=1))return 0;
 rc_login_show(&c);if(valid){rc_login_status=s;rc_login_revision++;}memset(&s,0,sizeof s);return 1;
}
#ifdef VT_SIMPLE_OWNER
#include "startup-guard.h"
static uint64_t rc_startup_checked;
static int rc_startup_cached;
static int rc_startup_pending(void){
 if(client.verified||!rc_api.launch_state||rc_api.launch_state()!=LH_CHILD)return 0;
 uint64_t now=sceKernelGetSystemTimeWide();
 if(rc_startup_checked&&now>=rc_startup_checked&&now-rc_startup_checked<500000ull)return rc_startup_cached;
 rc_startup_checked=now;
 VLoginCommand c={0};VLoginStatus s={0};
 rc_startup_cached=vl_read_file(VL_INITIAL_PATH,&c,sizeof c)&&vl_read_file(VL_STATUS_PATH,&s,sizeof s)&&vt_startup_pending(&c,&s,LH_CHILD,now);
 memset(&s,0,sizeof s);return rc_startup_cached;
}
#endif
static int rc_login_action(unsigned action){
 if(!rc_login_modal||rc_login_command.action==VLC_SIGNOUT||rc_login_promoting||rc_login_cancelled||!rc_login_command.session||rc_login_command.seq==UINT64_MAX)return 0;
 VLoginCommand c=rc_login_command;c.action=action;c.seq++;c.stamp=sceKernelGetSystemTimeWide();if(!vl_write_command(&c))return 0;
 rc_login_command=c;rc_login_seen=c.stamp;if(action==VLC_CANCEL){rc_login_cancelled=1;rc_login_set(VL_CANCELLING);}else {rc_login_promoting=1;rc_login_set(VL_WAIT);}return 1;
}
static void rc_login_close(void){rc_login_modal=0;rc_login_revision++;memset(&rc_login_status,0,sizeof rc_login_status);}
static int rc_launch_login(unsigned action){
 if(rc_launch_fault||!rc_core_ready()){screen_log("login_gate_core",-1);return 0;}
 uint32_t raw=(uint32_t)rc_api.status();int launch=rc_api.launch_state(),audit=rc_api.audit();
 screen_log("login_gate_status",raw);screen_log("login_gate_launch",launch);screen_log("login_gate_audit",audit);
 if(!bc_valid(raw)||launch!=LH_IDLE||audit!=0||(bc_state(raw)!=BS_OFF&&bc_state(raw)!=BS_RESTORED))return 0;
 uint64_t cookie=0;int rng=sceKernelGetRandomNumber(&cookie,sizeof cookie);if(rng<0||!cookie){screen_log("login_rng",rng);return 0;}
 if(!rc_mount_hold())return 0;
 int ticket=rc_api.handoff(0,0);screen_log("login_reserve",ticket>0?0:ticket);if(ticket<=0)return 0;
 if(action==VLC_SIGNOUT&&ticket!=1){int r=rc_api.handoff(2,(unsigned)ticket);screen_log("signout_reservation_release",r);return r==0?3:0;}
 VLoginCommand c={.session=cookie,.seq=1,.stamp=sceKernelGetSystemTimeWide(),.ticket=(unsigned)ticket,.action=action};
 int write_rc=vl_write_command_rc(&c);screen_log("login_request_write",write_rc);if(write_rc){int release=rc_api.handoff(2,(unsigned)ticket);screen_log("login_reservation_release",release);return 0;}
 if(rc_api.handoff(1,(unsigned)ticket)){(void)rc_api.handoff(2,(unsigned)ticket);return 0;}
 int result=rc_api.start_bg(0);screen_log("login_bg_start",result);if(result){rc_launch_fault=1;return 0;}
 rc_login_show(&c);
 return 1;
}
static int rc_service_start(void){
#ifdef VT_SERVICE_CLI
 if(rc_manual_began)return 1;
#ifndef VT_SIMPLE_OWNER
 /* A previous manual request may outlive the console. Never report an
  * old heartbeat as completion while the matched core's latch is set. */
 if(rc_core_ready()&&rc_api.launch_state()==LH_CHILD&&rc_api.handoff(7,0)==1){
  rc_manual_began=sceKernelGetSystemTimeWide();rc_manual_poll_at=0;rc_manual_stopping=1;return 1;
 }
#endif
#endif
 /* A verified service is already running, even with VPN deliberately OFF.
  * Repeated explicit start is idempotent; never reserve another owner. */
 if(client.verified)return 2;
 if(rc_login_resume()){return rc_login_status.phase==VL_AUTHORIZED&&!rc_login_promoting?rc_login_action(VLC_PROMOTE):1;}
#ifdef VT_SIMPLE_OWNER
 if(rc_startup_pending()){screen_log("startup_guard_wait",1);return 1;}
#endif
 if(rc_core_ready()&&rc_api.launch_state()==LH_CHILD){
#ifdef VT_SERVICE_CLI
  /* This explicit click owns a single bounded transaction. Give the
   * existing child a fresh challenge before requesting graceful stop. */
  uint64_t previous=client.client;live_probe();if(!client.client||client.client==previous||pending_op!=CT_PROBE)return 0;
  rc_manual_began=sceKernelGetSystemTimeWide();rc_manual_poll_at=0;rc_manual_stopping=0;
  screen_log("manual_start_probe",1);return 1;
#else
  /* The child owns the handoff, not necessarily a ready VPN. Request a
   * fresh challenge if the previous one expired, without starting a child. */
  if(live_unresponsive)live_probe();
  return 1;
#endif
 }
 SceIoStat identity={0};if(sceIoGetstat(VT_IDENTITY,&identity)<0||!SCE_S_ISREG(identity.st_mode)||identity.st_size!=132){
#ifdef VT_LAYOUT_V2
  if(!vt_identity_file("ux0:data/vt-login-identity-v1.bin"))return 0;
#else
  return 0;
#endif
 }
 return rc_launch_login(VLC_OPEN_SERVICE);
}
#ifdef VT_SERVICE_CLI
static void rc_manual_poll(void){
 if(!rc_manual_began)return;
#ifdef VT_SIMPLE_OWNER
 uint64_t now=sceKernelGetSystemTimeWide();if(now-rc_manual_poll_at<500000ull)return;rc_manual_poll_at=now;
 if(!rc_core_ready()||now<rc_manual_began){rc_manual_began=0;message=18;return;}
 uint64_t elapsed=now-rc_manual_began;int launch=rc_api.launch_state();
 if(!rc_manual_stopping&&client.verified){rc_manual_began=0;message=13;return;}
 if(!rc_manual_stopping&&rc_startup_pending()){rc_manual_began=0;message=8;return;}
 if(elapsed>=30000000ull){rc_manual_began=0;message=18;return;}
 if(launch==LH_IDLE){rc_manual_began=0;live_probe();outage_since=0;live_unresponsive=0;message=rc_launch_login(VLC_OPEN_SERVICE)?8:18;return;}
 if(launch!=LH_CHILD||elapsed<5000000ull){message=8;return;}
 /* First try independent recovery; never require an old daemon ACK. */
 int recovered=rc_simple_recover();
 if(recovered==0){screen_log("simple_recovery_pass",1);rc_manual_began=0;live_probe();outage_since=0;live_unresponsive=0;message=rc_launch_login(VLC_OPEN_SERVICE)?8:18;return;}
 if(!rc_manual_stopping){int rc=rc_api.request_stop((uint32_t)rc_api.status());screen_log("simple_stop_request",rc);if(!rc)rc_manual_stopping=1;}
 message=19;
#else
 uint64_t now=sceKernelGetSystemTimeWide();if(now-rc_manual_poll_at<250000ull)return;rc_manual_poll_at=now;
 if(!rc_core_ready()||now<rc_manual_began){rc_manual_began=0;message=18;return;}
 if(rc_manual_stopping)(void)rc_api.reap();
 uint32_t raw=(uint32_t)rc_api.status();int launch=rc_api.launch_state(),audit=rc_api.audit();
 /* A matched BG91 core acknowledges retirement without releasing its
  * permanent descriptor. Challenge again AFTER that acknowledgement. */
 if(rc_manual_stopping==1&&launch==LH_CHILD&&raw==BC_MAGIC&&rc_api.handoff(7,0)==0){
  uint64_t previous=client.client;live_probe();if(!client.client||client.client==previous||pending_op!=CT_PROBE){rc_manual_began=0;message=18;return;}
  rc_manual_stopping=2;screen_log("manual_recycle_ack",1);
 }
 if(rc_manual_stopping==2&&client.verified&&launch==LH_CHILD&&raw==BC_MAGIC&&rc_api.handoff(7,0)==0){rc_manual_began=0;message=13;screen_log("manual_recycle_verified",1);return;}
 unsigned action=ms_decide(rc_manual_stopping,client.verified,launch,raw,audit,now-rc_manual_began);
 if(action==MS_WAIT){message=rc_manual_stopping?19:8;return;}
 screen_log("manual_start_action",action);screen_log("manual_start_status",raw);screen_log("manual_start_launch",launch);screen_log("manual_start_audit",audit);
 if(action==MS_STOP){int rc=rc_api.request_stop(raw);screen_log("manual_start_stop",rc);if(!rc){rc_manual_stopping=1;message=19;return;}rc_manual_began=0;message=18;return;}
 rc_manual_began=0;
 if(action==MS_ATTACH){message=13;return;}
 if(action==MS_START){live_probe();outage_since=0;live_unresponsive=0;message=rc_launch_login(VLC_OPEN_SERVICE)?8:18;return;}
 message=18;
#endif
}
#endif
static int rc_open_helper(unsigned which){
 /* Never LoadExec in the background-capable parent. */
 if(which!=0)return 0;
 if(client.verified)return 2;
 return rc_login_resume()||rc_launch_login(VLC_ENROLL);
}
static int rc_signout_start(void){
 if(!rc_core_ready())return 0;
 /* VPN OFF is not proof of a terminated child. Never request termination
  * or erase identity while the resident module remains attached. */
 if(client.verified||rc_api.launch_state()!=LH_IDLE)return 3;
 return rc_launch_login(VLC_SIGNOUT);
}
#endif
