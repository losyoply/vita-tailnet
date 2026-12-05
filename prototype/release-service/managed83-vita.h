/* Included in generated user launcher, after the native route adapter. */
#include "managed83.h"
#include "../release-ui/vita-control-files.h"
#include <psp2/kernel/rng.h>
static Managed83 m83;
static CtConfig m83_cfg;
static uint64_t m83_poll_at,m83_publish_at;
static unsigned m83_initialized,m83_proof;
static uint32_t m83_ip;
static uint64_t m83_path_stamp[UI_MAX_PEERS];
#ifdef VT_MANAGED86
static int m86_heartbeat(void);
static uint64_t m86_beat_at;
#endif
static int m83_save(void *unused,const UiSelection *s){(void)unused;return ct_save_config(&m83_cfg,s);}
static int m83_init(void){uint64_t cookie=0;if(ct_load_config(&m83_cfg)<0||sceKernelGetRandomNumber(&cookie,sizeof cookie)<0||!cookie)return 0;m83=(Managed83){.instance=cookie,.selection=m83_cfg.selected};m83_initialized=1;return 1;}
static void m83_clear_paths(void){memset(m83_path_stamp,0,sizeof m83_path_stamp);for(unsigned i=0;i<m83.count;i++)m83.peers[i].path=UI_PATH_UNKNOWN;}
static void m83_update(int force){if(!m83_initialized)return;uint64_t now=sceKernelGetSystemTimeWide();if(!force&&now-m83_poll_at<100000ull)return;m83_poll_at=now;CtRequest q;uint64_t ack=m83.ack,client=m83.client;if(ct_read_request(&q,now))(void)m83_request(&m83,&q,now,m83_save,NULL);if(m83.phase==UI_ON&&(!pilot_armed||!pilot_epoch())){m83.phase=UI_RECONNECTING;m83_proof=0;m83_ip=0;}if(m83.phase!=UI_ON||!m83_proof)m83_clear_paths();else for(unsigned i=0;i<m83.count;i++)m83.peers[i].path=ui_path_age(m83.peers[i].path,now,m83_path_stamp[i]);if(m83.client&&(force||ack!=m83.ack||client!=m83.client||now-m83_publish_at>=750000ull)){CtStatus st;if(m83_snapshot(&m83,now,m83_ip,m83_proof,&st)&&ct_write_file("status",st.seq,&st,sizeof st))m83_publish_at=now;}}
int vt83_catalog(const UiPeer *p,unsigned n){if(!m83_initialized&&!m83_init())return -1;if(!m83_catalog(&m83,p,n))return -1;m83_clear_paths();m83_update(1);return 0;}
static int m83_service_beat(void){
#ifdef VT_MANAGED86
 uint64_t now=sceKernelGetSystemTimeWide();if(!m86_beat_at||now-m86_beat_at>=1000000ull){if(!m86_heartbeat())return 0;m86_beat_at=now;}
#endif
#ifdef VT_MANAGED92
 vt92_progress();
#endif
 return 1;}
int vt83_selection(uint8_t *keys,unsigned capacity){if(!m83_service_beat())return -1;m83_update(0);
#ifdef VT_MANAGED92
 if(vt92_cancelled())return -1;
#endif
 if(!m83_initialized||!keys||capacity<160)return -1;
 if(!m83.wanted){
#ifdef VT_MANAGED87
 if(m83.phase==UI_STOPPING&&!pilot_attempted&&!pilot_armed&&!pilot_changed&&!resume_abort){m83.phase=UI_OFF;m83.started=0;m83_update(1);}
#endif
 return 0;}memcpy(keys,m83.selection.keys,160);return m83.selection.count;}
int vt83_wanted(void){if(!m83_service_beat())return -1;m83_update(0);
#ifdef VT_BG93_FAULT_TEST
 if(m83_proof&&m83.wanted&&m83.phase==UI_ON)vt93_fault_test(pilot_log);
#endif
#ifdef VT_MANAGED92
 if(vt92_cancelled())return -1;
#endif
 return m83.wanted;}
void vt83_online(uint32_t ip){if(m83.wanted&&pilot_armed&&pilot_route.state==FR_LIVE&&pilot_epoch()){if(!m83_proof||m83.phase!=UI_ON)m83_clear_paths();m83_ip=ip;m83_proof=1;m83.phase=UI_ON;m83_update(1);}}
/* Receive path observed only after authenticated WG payload was accepted
 * by native admission. This is not a guessed Disco/DERP connection type. */
void vt83_path(unsigned lane,unsigned direct){if(!m83_proof||!pilot_epoch()||lane>=multi_plan.plan.network.count||direct>1)return;for(unsigned i=0;i<m83.count;i++)if(!memcmp(m83.peers[i].key,multi_plan.peers[lane].key,32)){m83.peers[i].path=direct?UI_PATH_DIRECT:UI_PATH_DERP;m83_path_stamp[i]=sceKernelGetSystemTimeWide();break;}}
void vt83_offline(int clean){if(!pilot_attempted&&m83.started&&!m83.wanted&&!resume_abort)clean=1;m83_proof=0;m83_ip=0;m83.wanted=0;m83.phase=clean?UI_OFF:UI_ERROR;
#ifdef VT_MANAGED86
 if(clean){m83.started=0;m86_beat_at=0;}
#endif
 m83_update(1);}
#ifdef VT_MANAGED87
static void m87_retry_ready(void){m83_proof=0;m83_ip=0;m86_beat_at=0;m83.started=m83.wanted;m83.phase=m83.wanted?UI_RECONNECTING:UI_OFF;for(unsigned i=0;i<m83.count;i++)m83.peers[i].path=UI_PATH_UNKNOWN;m83_update(1);}
#endif
