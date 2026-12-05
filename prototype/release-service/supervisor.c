#include "supervisor.h"
#include <string.h>
#include <limits.h>
static int same(RSNetwork a,RSNetwork b){return a.native==b.native&&a.shell==b.shell&&a.link==b.link;}
static int eq(RSTicket a,RSTicket b){return a.serial&&a.serial==b.serial&&same(a.network,b.network);}
static int ready(RSNetwork n){return n.ready==1&&n.shell>=0&&n.link&&((n.native==0&&n.shell==0)||((n.native&7u)==6u&&(n.shell&3)==2));}
static int tail(uint32_t ip){return (ip&0xffc00000u)==0x64400000u;}
static void changed(ReleaseService *s){if(s->revision<UINT64_MAX)s->revision++;else{s->phase=RS_QUARANTINE;s->wanted=0;s->ip=0;}}
static void phase(ReleaseService *s,unsigned p){if(s->phase!=p){s->phase=p;changed(s);}}
static void retire(ReleaseService *s){s->ip=0;s->close_issued=0;phase(s,RS_RETIRE);}
static void quarantine(ReleaseService *s){s->wanted=0;s->ip=0;phase(s,RS_QUARANTINE);}
static void delay(ReleaseService *s,uint64_t now){unsigned ms=250u<<(s->retry<6?s->retry:6);if(s->retry<6)s->retry++;s->deadline=now>UINT64_MAX-ms?UINT64_MAX:now+ms;}
void rs_init(ReleaseService *s){memset(s,0,sizeof *s);s->revision=1;}
int rs_request(ReleaseService *s,uint64_t cmd,unsigned on){if(!s||!cmd||cmd<=s->command||on>1||s->phase==RS_QUARANTINE)return 0;s->command=cmd;if(s->wanted!=on){s->wanted=on;changed(s);}if(!on){s->deadline=0;s->retry=0;s->ever_active=0;if(s->phase==RS_PREPARE||s->phase==RS_ACTIVE)retire(s);else if(s->phase==RS_WAIT)phase(s,RS_OFF);}else if(s->phase==RS_OFF){s->retry=0;s->deadline=0;phase(s,RS_WAIT);}return 1;}
RSAction rs_tick(ReleaseService *s,RSNetwork n,uint64_t now){RSAction a={0};if(!s)return a;s->latest=n;
 if((s->phase==RS_ACTIVE||s->phase==RS_PREPARE)&&(!s->wanted||!ready(n)||!same(n,s->owner.network)))retire(s);
 if(s->phase==RS_RETIRE&&!s->close_issued){s->close_issued=1;a=(RSAction){RS_CLOSE,s->owner};return a;}
 if(s->phase==RS_WAIT&&s->wanted&&ready(n)&&now>=s->deadline){if(s->serial==UINT64_MAX){quarantine(s);return a;}s->owner=(RSTicket){++s->serial,n};phase(s,RS_PREPARE);a=(RSAction){RS_OPEN,s->owner};}
 return a;}
int rs_opened(ReleaseService *s,RSTicket t,RSNetwork n,unsigned result,uint32_t ip,unsigned auth,unsigned routes,unsigned forward,uint64_t now){(void)now;
 if(!s||!eq(t,s->owner)||s->phase!=RS_PREPARE)return 0;
 /* Even an unsuccessful partial open may own resources; always retire.
  * Never accept a stale result after stop, sleep, or link change. */
 if(result==RS_UNSAFE){quarantine(s);return 0;}
 if(result!=RS_OK||!s->wanted||!ready(n)||!same(n,t.network)||!tail(ip)||auth!=1||routes!=1||forward!=1){retire(s);return 0;}
 s->ip=ip;s->retry=0;s->ever_active=1;phase(s,RS_ACTIVE);return 1;}
int rs_closed(ReleaseService *s,RSTicket t,unsigned retired,unsigned routes,unsigned alias,uint64_t now){
 if(!s||s->phase!=RS_RETIRE||!s->close_issued||!eq(t,s->owner))return 0;
 /* A timeout or lost ownership is not a cleanup certificate. Keep the
  * service quarantined, with no new route mutation or owner allocation. */
 if(retired!=1||routes!=1||alias!=1){quarantine(s);return 0;}
 memset(&s->owner,0,sizeof s->owner);s->close_issued=0;s->ip=0;
 if(s->wanted){delay(s,now);phase(s,RS_WAIT);}else{phase(s,RS_OFF);s->deadline=0;}return 1;}
int rs_fault(ReleaseService *s,RSTicket t){if(!s||!eq(t,s->owner)||(s->phase!=RS_ACTIVE&&s->phase!=RS_PREPARE))return 0;retire(s);return 1;}
int rs_live(const ReleaseService *s,RSTicket t,RSNetwork n){return s&&s->phase==RS_ACTIVE&&s->wanted&&eq(t,s->owner)&&ready(n)&&same(n,t.network);}
RSView rs_view(const ReleaseService *s,RSNetwork n){RSView v={0};if(!s)return v;v.revision=s->revision;v.wanted=s->wanted;
 if(s->phase==RS_QUARANTINE){v.state=RS_UI_ERROR;return v;}
 if(rs_live(s,s->owner,n)){v.state=RS_UI_ON;v.ip=s->ip;v.auth=v.routes=v.forward=1;return v;}
 if(!s->wanted){v.state=s->phase==RS_OFF?RS_UI_OFF:RS_UI_STOPPING;return v;}
 v.state=(s->ever_active||s->phase==RS_RETIRE)?RS_UI_RECONNECTING:RS_UI_STARTING;return v;}
