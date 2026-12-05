#include <assert.h>
#include <stdio.h>
#include "restart.h"
typedef struct { int dead,drained,parked,requests,allowed,fail_park; unsigned removed; Detail base,installed[2]; unsigned state[2]; VtRouteIntent intent; } Fake;
static int exited(void *p,const VtOwner *v){return ((Fake*)p)->dead&&v->generation==1;}
static int request_exit(void *p,const VtOwner *v){assert(v->fenced);((Fake*)p)->requests++;return 0;}
static int drain(void *p,const VtOwner *v){assert(v->fenced);return ((Fake*)p)->drained;}
static int parked(void *p,const VtOwner *v){assert(v->fenced);return ((Fake*)p)->parked;}
static int guard(void *p,const VtRouteIntent *i){Fake *f=p;return f->allowed&&i->pid==10&&i->session==1&&i->virt==4&&(!f->dead||f->drained);}
static int read_route(void *p,uint32_t ip,int def,const char *name,Detail *d){Fake *f=p;(void)def;*d=f->base;
 for(unsigned n=0;n<2;n++)if(ip==f->intent.peers[n]&&f->state[n]){*d=f->installed[n];if(f->state[n]==2)d->gw=1;}
 d->name_match=!strcmp(name,d->index==4?"other0":"wlan0");return 1;}
static int remove_route(void *p,const HRSpec *s,const Detail *d){Fake *f=p;unsigned n=s->peer==f->intent.peers[0]?0:1;assert(s->peer==f->intent.peers[n]&&mr_same(d,&f->installed[n])&&f->state[n]==1&&f->dead&&f->drained);f->removed++;f->state[n]=0;return 0;}
static int idle(void *p,const VtRouteIntent *i){Fake *f=p;assert(i->own==f->intent.own&&i->virt==4&&!f->state[0]&&!f->state[1]);if(f->fail_park)return 1;f->parked=1;return 0;}
static int final_idle(void *p,const VtRouteIntent *i){Fake *f=p;return i->virt==4&&f->parked;}
static void setup(VtService *s,Fake *f){
 *s=(VtService){0};*f=(Fake){.allowed=1,.base={.flags=RF_UP|RF_GATEWAY,.ifa=0xc0a80102,.gw=0xc0a80101,.index=2,.link_index=2,.name_match=1,.gw_family=2,.have=RD_DST|RD_MASK|RD_IFA|RD_GW|RD_IFP},.intent={.pid=10,.session=1,.native=0,.shell=0,.own=0x64400001,.wifi=2,.virt=4,.count=2,.peers={0x64400100,0x64400101},.control=0x01010101,.relays={.count=1,.ip={0x02020202}}}};
 for(unsigned n=0;n<2;n++)f->installed[n]=(Detail){.flags=RF_UP|RF_HOST|HR_STATIC|RF_LLINFO,.dst=f->intent.peers[n],.ifa=f->intent.own,.gw=HR_MAC_MATCH,.index=4,.link_index=4,.name_match=1,.gw_link=4,.gw_family=18,.have=RD_DST|RD_IFA|RD_GW|RD_IFP};
 assert(vt_claim(&s->owner,10,20,1));
}
static void install(VtService *s,Fake *f,VtRouteOps *o){assert(vrr_capture(&s->routes,&f->intent,o));f->state[0]=f->state[1]=1;assert(vrr_observe_installed(&s->routes,o));}
int main(void){VtService s;Fake f;VtRestartOps o={&f,exited,request_exit,drain,parked,{&f,guard,read_route,remove_route,idle,final_idle}};
 setup(&s,&f);assert(vt_restart(&s,&o,1)==VTR_ATTACH&&f.requests==0);
 install(&s,&f,&o.route);
 assert(vt_restart(&s,&o,0)==VTR_WAIT&&s.owner.fenced&&f.requests==1&&!vt_admit(&s.owner,10,20,1));
 f.dead=1;assert(vt_restart(&s,&o,0)==VTR_WAIT&&!f.removed);f.drained=1;
 assert(vt_restart(&s,&o,0)==VTR_START&&f.removed==2&&!s.owner.pid&&vt_claim(&s.owner,11,21,1)&&s.owner.generation==2);
 setup(&s,&f);assert(vrr_capture(&s.routes,&f.intent,&o.route));f.dead=f.drained=f.parked=1;assert(vt_restart(&s,&o,0)==VTR_ERROR&&s.owner.fenced&&!f.removed);
 setup(&s,&f);install(&s,&f,&o.route);f.dead=f.drained=1;f.state[0]=2;assert(vt_restart(&s,&o,0)==VTR_ERROR&&s.owner.fenced&&!f.removed);
 setup(&s,&f);install(&s,&f,&o.route);f.dead=f.drained=1;f.state[0]=0;assert(vt_restart(&s,&o,0)==VTR_START&&f.removed==1);
 setup(&s,&f);install(&s,&f,&o.route);f.dead=f.drained=1;f.base.gw++;assert(vt_restart(&s,&o,0)==VTR_ERROR&&!f.removed);
 setup(&s,&f);f.dead=f.drained=f.parked=1;assert(vt_restart(&s,&o,1)==VTR_START&&!s.owner.pid);
 setup(&s,&f);f.state[0]=2;assert(!vrr_capture(&s.routes,&f.intent,&o.route)&&s.routes.phase==VRR_EMPTY);
 setup(&s,&f);assert(vrr_capture(&s.routes,&f.intent,&o.route));f.state[0]=1;f.state[1]=2;assert(!vrr_observe_installed(&s.routes,&o.route)&&s.routes.phase==VRR_INTENT);
 setup(&s,&f);install(&s,&f,&o.route);assert(!vrr_clear_live(&s.routes,&o.route));f.state[0]=f.state[1]=0;f.base.gw++;assert(vrr_clear_live(&s.routes,&o.route)&&s.routes.phase==VRR_EMPTY);
 setup(&s,&f);install(&s,&f,&o.route);f.dead=f.drained=1;f.fail_park=1;assert(vt_restart(&s,&o,0)==VTR_ERROR&&f.removed==2&&s.routes.phase==VRR_INSTALLED&&s.owner.fenced);f.fail_park=0;assert(vt_restart(&s,&o,0)==VTR_START&&f.removed==2&&s.routes.phase==VRR_EMPTY);
 setup(&s,&f);assert(vrr_parked_record(&s.routes,10,1,0,0,2,4)&&s.routes.phase==VRR_PARKED&&!s.routes.intent.own&&!s.routes.intent.count);f.dead=f.drained=1;assert(vt_restart(&s,&o,0)==VTR_ERROR&&!f.removed&&s.owner.fenced);f.parked=1;assert(vt_restart(&s,&o,0)==VTR_START&&!s.owner.pid&&!f.removed);
 setup(&s,&f);assert(vrr_capture(&s.routes,&f.intent,&o.route)&&!vrr_parked_record(&s.routes,10,1,0,0,2,4)&&s.routes.phase==VRR_INTENT);
 puts("SIMPLE_RESTART_AND_ROUTE_PASS 14 scenarios (single record)");return 0;}
