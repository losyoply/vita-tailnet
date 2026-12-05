/* Actual Vita route socket candidate. Never install a default or subnet
 * route. A fresh attached interface and exclusive route-mutation context
 * must be established externally; this is not an exported API or plugin. */
#include "host_route.h"
#include "../rebase_gate.h"
#include <psp2/net/net.h>
#include <psp2/net/net_syscalls.h>
#include <psp2/kernel/threadmgr.h>
#include <errno.h>
static int message(const HRSpec *s,unsigned op,uint32_t seq){
 uint8_t q[RH+68] __attribute__((aligned(4))),b[RCAP] __attribute__((aligned(4)));unsigned n=hr_request(s,op,seq,q,sizeof q);if(!n)return EINVAL;
 int fd=sceNetSyscallSocket("vt_host_route",17,SCE_NET_SOCK_RAW,0);if(fd<0)return EIO;
 SceNetIovec v={q,n};SceNetMsghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;
 int rc=sceNetSyscallSendmsg(fd,&m,SCE_NET_MSG_DONTWAIT),result=EIO;
 if(rc==(int)n){for(unsigned j=0;j<40;j++){memset(b,0,sizeof b);memset(&m,0,sizeof m);v.iov_base=b;v.iov_len=sizeof b;m.msg_iov=&v;m.msg_iovlen=1;rc=sceNetSyscallRecvmsg(fd,&m,SCE_NET_MSG_DONTWAIT);if(rc==0||rc==-35){sceKernelDelayThread(1000);continue;}if(rc<0||rc>(int)sizeof b)break;int a=hr_ack(b,(size_t)rc,op,seq);if(!a)continue;result=a==1?0:EACCES;break;}}
 if(sceNetSyscallClose(fd)){result=EIO;}
 return result;
}
static int query(HRVita *t,uint32_t ip,int def,const char *name,Detail *out){
 if(t->seq==UINT32_MAX||(def?ip!=0:(!ip||(ip!=t->spec.peer&&ip!=t->spec.own&&ip!=t->control&&ip!=t->relay&&!nu_contains(&t->relays,ip)))))return 0;
 uint32_t seq=++t->seq;uint8_t q[RH+32] __attribute__((aligned(4))),b[RCAP] __attribute__((aligned(4)));unsigned n=request(q,!def,seq);w32(q+RH+4,ip);
 int fd=sceNetSyscallSocket("vt_host_read",17,SCE_NET_SOCK_RAW,0);if(fd<0)return 0;
 SceNetIovec v={q,n};SceNetMsghdr m={0};m.msg_iov=&v;m.msg_iovlen=1;
 int rc=sceNetSyscallSendmsg(fd,&m,SCE_NET_MSG_DONTWAIT),ok=0;
 if(rc==(int)n){for(unsigned j=0;j<40;j++){memset(b,0,sizeof b);memset(&m,0,sizeof m);v.iov_base=b;v.iov_len=sizeof b;m.msg_iov=&v;m.msg_iovlen=1;rc=sceNetSyscallRecvmsg(fd,&m,SCE_NET_MSG_DONTWAIT);if(rc==0||rc==-35){sceKernelDelayThread(1000);continue;}if(rc<0||rc>(int)sizeof b)break;int a=hr_parse(b,(size_t)rc,seq,name,out);if(!a)continue;ok=a==1;break;}}
 return sceNetSyscallClose(fd)==0&&ok;
}
static int guard(HRVita *t,int quiet){return t&&hr_valid(&t->spec)&&t->guard&&t->guard(t->ctx,&t->spec,quiet)==1;}
static int relay_baseline(void *v,uint32_t ip){HRVita *t=v;Detail d={0};return query(t,ip,0,"wlan0",&d)&&mr_same(&d,&t->baseline);}
static int baseline(HRVita *t){
 Detail d={0};if(!t->control||!t->relay||dr_tail(t->control)||dr_tail(t->relay))return 0;
 if(!query(t,0,1,"wlan0",&d)||!mr_default(&d,t->spec.wifi)||!mr_same(&d,&t->baseline)||!relay_baseline(t,t->control))return 0;
 /* Legacy primary-only capture is read-only. Before any mutation the
  * helper installs and independently verifies the full endpoint table. */
 return t->relays.count?(t->relay==t->relays.ip[0]&&nu_verify(&t->relays,relay_baseline,t)):relay_baseline(t,t->relay);
}
int vt_host_route_read_default(HRVita *t,Detail *out){
  return t&&out&&query(t,0,1,"wlan0",out)&&rebase_default(out,t->spec.wifi,t->spec.virt);
 }
 int vt_host_route_underlay(HRVita *t){return t&&baseline(t)?0:ESTALE;}
static int fallback(HRVita *t){Detail d={0};return baseline(t)&&query(t,t->spec.peer,0,"wlan0",&d)&&mr_same(&d,&t->baseline);}
int vt_host_route_peer_fallback(HRVita *t){return t&&fallback(t)?0:ESTALE;}
int vt_host_route_capture(HRVita *t,Detail *d){if(!t||!d||!query(t,0,1,"wlan0",d)||!mr_default(d,d->index))return EACCES;t->spec.wifi=d->index;t->baseline=*d;return vt_host_route_pre_alias(t);}
int vt_host_route_pre_alias(HRVita *t){Detail d={0};return t&&fallback(t)&&query(t,t->spec.own,0,"wlan0",&d)&&mr_same(&d,&t->baseline)?0:ESTALE;}
static int observed(HRVita *t){Detail d={0};return baseline(t)&&query(t,t->spec.peer,0,"other0",&d)&&hr_exact(&t->spec,&d)&&mr_same(&d,&t->installed);}
int vt_host_route_add(HRVita *t){
 if(!guard(t,1)||t->state!=HR_NEW||!mr_default(&t->baseline,t->spec.wifi)||!fallback(t)||!guard(t,1)||t->seq==UINT32_MAX)return EACCES;
 t->state=HR_PENDING;
 int ack=message(&t->spec,HR_ADD,++t->seq);
 if(!baseline(t)||!guard(t,1)){t->state=HR_UNCERTAIN;return EIO;}
 if(query(t,t->spec.peer,0,"other0",&t->installed)&&hr_exact(&t->spec,&t->installed)&&guard(t,1)){t->state=HR_LIVE;return ack?EIO:0;}
 /* If the write did not create a route, allow exact owned alias cleanup.
  * Any unknown/mismatched route remains quarantined; never delete it. */
 if(fallback(t)&&guard(t,1)){t->state=HR_NEW;return EIO;}
 t->state=HR_UNCERTAIN;return EIO;
}
int vt_host_route_live(HRVita *t){return guard(t,0)&&t->state==HR_LIVE&&observed(t)&&guard(t,0)?0:ESTALE;}
/* Read-only readiness before any mutation. A positive fallback read
  * means no owned /32 presently wins; a failed GET means unknown. */
int vt_host_route_retire_preflight(HRVita *t){
 if(!guard(t,1))return ESTALE;
 if(t->state==HR_LIVE&&(observed(t)||fallback(t))&&guard(t,1))return 0;
 return (t->state==HR_NEW||t->state==HR_CLOSED)&&fallback(t)&&guard(t,1)?0:ESTALE;
}
int vt_host_route_remove(HRVita *t){
 if(guard(t,1)&&t->state==HR_LIVE&&fallback(t)&&guard(t,1)){
  t->state=HR_CLOSED;return 0; /* no deletion of absent/foreign route */
 }
 /* No blind delete after an ambiguous add or a foreign replacement.
  * Firmware has not demonstrated atomic compare-and-delete. */
 if(!guard(t,1)||t->state!=HR_LIVE||!observed(t)||!guard(t,1)||t->seq==UINT32_MAX)return EACCES;
 t->state=HR_UNCERTAIN;int rc=message(&t->spec,HR_DEL,++t->seq);
 if(!fallback(t)||!guard(t,1))return EIO;
 t->state=HR_CLOSED;return rc;
}

/* Read-only classification of a previously installed /32. A positive
 * fallback is the only proof of absence; ambiguous reads never add. */
#include "../../resident-resume/retain_repair.h"
unsigned vt_host_route_resume_state(HRVita *t){
 if(!t||t->state!=HR_LIVE||!hr_valid(&t->spec))return RP_UNKNOWN;
 if(observed(t))return RP_EXACT;
 return fallback(t)?RP_MISSING:RP_UNKNOWN;
}
int vt_host_route_resume_add(HRVita *t,int (*lease)(void *),void *ctx){
 if(!lease||!lease(ctx)||!guard(t,0)||vt_host_route_resume_state(t)!=RP_MISSING||!lease(ctx)||!guard(t,0)||t->seq==UINT32_MAX)return 0;
 t->state=HR_PENDING;int rc=message(&t->spec,HR_ADD,++t->seq);
 if(!lease(ctx)||!guard(t,0)||!baseline(t)){t->state=HR_UNCERTAIN;return 0;}
 Detail fresh={0};
 if(!rc&&query(t,t->spec.peer,0,"other0",&fresh)&&hr_exact(&t->spec,&fresh)&&mr_same(&t->installed,&fresh)&&lease(ctx)&&guard(t,0)){t->state=HR_LIVE;return 1;}
 t->state=HR_UNCERTAIN;return 0;
}
