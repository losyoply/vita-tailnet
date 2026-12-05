#ifndef VT_DYNAMIC_ROUTE_PREFLIGHT_H
#define VT_DYNAMIC_ROUTE_PREFLIGHT_H
#include "../4b30a/route-proof.h"
/* Read-only lookup model. LPM results, never an ownership token. */
typedef struct {uint32_t own,peer,control,relay;unsigned wifi;} DRSpec;
static inline int dr_tail(uint32_t ip){return (ip&0xffc00000u)==0x64400000u;}
static inline int dr_spec(const DRSpec *s){return s&&s->wifi&&dr_tail(s->own)&&dr_tail(s->peer)&&s->own!=s->peer&&s->control&&s->relay&&!dr_tail(s->control)&&!dr_tail(s->relay);}
static inline int dr_snapshot(const DRSpec *s,MRRead read,void *ctx,Detail *out){
 if(!dr_spec(s)||!read||!out)return 0;
 /* Real Vita RTM_GET replies may all carry PID zero. Consistency is
  * corroboration only; the reply PID never proves route ownership. */
 Detail base={0},d={0};if(!read(ctx,0,1,"wlan0",&base)||!mr_default(&base,s->wifi))return 0;
 uint32_t ips[]={s->own,s->peer,s->control,s->relay};
 for(unsigned i=0;i<4;i++){if(!read(ctx,ips[i],0,"wlan0",&d)||!mr_default(&d,s->wifi)||!mr_same(&base,&d)||d.pid!=base.pid)return 0;}
 if(!read(ctx,0,1,"wlan0",&d)||!mr_same(&base,&d)||d.pid!=base.pid)return 0;
 *out=base;return 1;
}
static inline int dr_verify(const DRSpec *s,MRRead read,void *ctx){Detail a={0},b={0};return dr_snapshot(s,read,ctx,&a)&&dr_snapshot(s,read,ctx,&b)&&mr_same(&a,&b)&&a.pid==b.pid;}
/* Record predicates, not IPs, interface names, raw sockaddr or process IDs.
 * All checks remain strict. A zero status means no mismatch. */
static inline unsigned dr_detail_status(const Detail *d,unsigned wifi){
 unsigned e=0;
 if(!interface_exact(d,wifi)){e|=1;}
 if(!route_live(d)){e|=2;}
 if(!(d->flags&RF_GATEWAY)||(d->flags&(RF_HOST|RF_LLINFO)))e|=4;
 if((d->have&(RD_DST|RD_MASK|RD_IFA|RD_GW))!=(RD_DST|RD_MASK|RD_IFA|RD_GW))e|=8;
 if(d->dst||d->mask){e|=16;}
 if(!d->ifa||d->gw_family!=2||!d->gw){e|=32;}
 return e;
}
static inline int dr_observe(const DRSpec *s,MRRead read,void *ctx,unsigned result[12]){
 if(!dr_spec(s)||!read||!result){return 0;}
 Detail base={0};int have_base=0,ok=1;
 const uint32_t ips[]={0,s->own,s->peer,s->control,s->relay,0};
 for(unsigned j=0;j<12;j++){
  unsigned i=j%6;Detail d={0};unsigned e=0;
  if(!read(ctx,ips[i],i==0||i==5,"wlan0",&d)){result[j]=256;ok=0;continue;}
  e=dr_detail_status(&d,s->wifi);
  if(!j){base=d;have_base=1;}else if(!have_base)e|=512;else{if(!mr_same(&base,&d))e|=128;if(base.pid!=d.pid)e|=1024;}
  result[j]=e;if(e)ok=0;
 }return ok;
}
#endif
