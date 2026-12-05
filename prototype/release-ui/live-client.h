#include <psp2/kernel/rng.h>
#include <psp2/kernel/threadmgr.h>
#include "vita-control-files.h"
#include "request-retry.h"
static CtClient client;
static CtConfig config;
static UiSelection pending_selection;
static uint64_t last_poll,last_response,last_request;
static uint64_t request_began,outage_since;
static unsigned live_unresponsive;
static CtRequest pending_request;
static unsigned pending_op,config_bad;
static int live_send(unsigned op,const UiSelection *selection){uint64_t now=sceKernelGetSystemTimeWide();if(!client.client||!now||client.request==UINT64_MAX||(op!=CT_PROBE&&(!client.verified||!ct_recent(now,last_response))))return 0;CtRequest r={.seq=client.request+1,.instance=op==CT_PROBE?0:client.instance,.client=client.client,.issued=now,.op=op,.selected=*selection};ct_request_seal(&r);if(!ct_write_file("request",r.seq,&r,sizeof r))return 0;client.request=r.seq;last_request=request_began=now;pending_request=r;pending_op=op;pending_selection=*selection;return 1;}
static void live_probe(void){uint64_t cookie=0;if(sceKernelGetRandomNumber(&cookie,sizeof cookie)<0||!cookie){message=5;return;}client=(CtClient){.client=cookie};m.generation=0;m.status=UI_OFF;m.ip=0;m.requested=0;for(unsigned i=0;i<m.count;i++)m.peers[i].path=UI_PATH_UNKNOWN;last_response=0;pending_op=0;if(!live_send(CT_PROBE,&config.selected))message=5;}
#if defined(VT_RELEASE_PARENT)||defined(VT_STANDALONE_UI)
static int live_has_identity(void){SceIoStat st={0};return sceIoGetstat(VT_IDENTITY,&st)>=0&&SCE_S_ISREG(st.st_mode)&&st.st_size==132;}
static void live_reset_account(void){unsigned page=m.page;memset(&m,0,sizeof m);m.page=page;memset(&client,0,sizeof client);memset(&config,0,sizeof config);memcpy(config.selected.magic,"VTS1",4);memset(&pending_selection,0,sizeof pending_selection);memset(&pending_request,0,sizeof pending_request);last_response=last_request=request_began=outage_since=0;pending_op=config_bad=live_unresponsive=0;}
#endif
static void live_init(void){memset(&m,0,sizeof m);
#if defined(VT_RELEASE_PARENT)||defined(VT_STANDALONE_UI)
 if(!live_has_identity()){live_reset_account();return;}
#endif
 int rc=ct_load_config(&config);if(rc<0){config_bad=1;memcpy(config.selected.magic,"VTS1",4);message=5;}CtStatus cached;if(ct_read_catalog(&cached))ct_cached_catalog(&m,&cached,&config.selected);
#if !defined(VT_RELEASE_PARENT)&&!defined(VT_STANDALONE_UI)
 live_probe();
#endif
}
static void live_poll(void){uint64_t now=sceKernelGetSystemTimeWide();if(now-last_poll<250000ull)return;last_poll=now;CtStatus s;
#if defined(VT_RELEASE_PARENT)||defined(VT_STANDALONE_UI)
 if(!live_has_identity()){if(client.client||m.count||config.selected.count)live_reset_account();return;}
 /* Defer the first probe until the parent has checked for a pending
  * signout modal, avoiding writes while the cold child erases account IPC. */
 if(!client.client){live_probe();return;}
#endif
 if(ct_read_status(&s,&client,now)&&ct_accept(&client,&m,&s,now)){last_response=s.stamp;unsigned op=pending_op;pending_op=0;/* Service alone owns durable selection writes. Re-read after an acknowledged transaction or a new challenge. */if(op==CT_SELECT||op==CT_PROBE){CtConfig loaded;int rc=ct_load_config(&loaded);if(rc<0||(op==CT_SELECT&&!s.error&&(rc!=1||memcmp(&loaded.selected,&pending_selection,sizeof pending_selection)))){config_bad=1;message=5;return;}config=loaded;config_bad=0;}if(s.error)message=5;else if(op)message=0;}
 if(!ct_recent(now,last_response)){
  client.verified=0;m.status=UI_OFF;m.ip=0;m.requested=0;
  for(unsigned i=0;i<m.count;i++)m.peers[i].path=UI_PATH_UNKNOWN;
  unsigned action=cr_action(now,request_began,last_request,pending_op);
  if(action==CR_REPEAT){CtRequest r=pending_request;if(cr_renew(&r,&client,now)&&ct_write_file("request",r.seq,&r,sizeof r)){pending_request=r;last_request=now;}}
  else if(action==CR_CHALLENGE){unsigned lost=pending_op&&pending_op!=CT_PROBE;live_probe();if(lost)message=5;}
 }
 outage_since=cr_outage(outage_since,now,client.verified);
 live_unresponsive=cr_unresponsive(outage_since,now);
}
static void live_activate(void){if(m.page==UI_SETTINGS){message=7;return;}if(!client.verified){message=3;return;}if(pending_op){message=4;return;}if(m.page==UI_DEVICES){if(config_bad||m.focus>=m.count){message=5;return;}UiSelection s=config.selected;if(!ui_selection_toggle(&s,m.peers[m.focus].key)){message=2;return;}message=live_send(CT_SELECT,&s)?4:5;}else if(m.requested){message=live_send(CT_STOP,&config.selected)?4:5;}else{if(config_bad||!config.selected.count){message=6;return;}message=live_send(CT_START,&config.selected)?4:5;}}
