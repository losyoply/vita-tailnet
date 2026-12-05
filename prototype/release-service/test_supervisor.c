#include "supervisor.h"
#include "../release-ui/model.h"
#include <assert.h>
#include <stdio.h>
static const RSNetwork initial={0,0,1,1};
static RSNetwork wake(unsigned i,uint64_t link){return (RSNetwork){(i<<3)|6,(int32_t)((i<<2)|2),link,1};}
static RSTicket open(ReleaseService *s,RSNetwork n,uint64_t now){RSAction a=rs_tick(s,n,now);assert(a.action==RS_OPEN&&a.ticket.serial);assert(rs_tick(s,n,now).action==RS_NONE);return a.ticket;}
static void live(ReleaseService *s,RSTicket t,RSNetwork n,uint64_t now){assert(rs_opened(s,t,n,RS_OK,0x64400101,1,1,1,now));assert(rs_live(s,t,n));RSView v=rs_view(s,n);UiModel m={0};assert(ui_observe(&m,v.revision,v.wanted,v.state,v.ip,v.auth,v.routes,v.forward)&&m.status==UI_ON);}
static void close_ok(ReleaseService *s,RSTicket t,RSNetwork n,uint64_t now){RSAction a=rs_tick(s,n,now);assert(a.action==RS_CLOSE&&a.ticket.serial==t.serial);assert(rs_tick(s,n,now).action==RS_NONE);assert(!rs_live(s,t,n));assert(rs_closed(s,t,1,1,1,now));}
int main(void){for(unsigned j=0;j<10000;j++){
 ReleaseService s;rs_init(&s);assert(rs_view(&s,initial).state==RS_UI_OFF&&rs_tick(&s,initial,0).action==RS_NONE);assert(rs_request(&s,1,1));RSTicket a=open(&s,initial,0);live(&s,a,initial,1);
 RSNetwork quiet={9,1,2,0};assert(!rs_live(&s,a,quiet)&&rs_view(&s,quiet).state==RS_UI_RECONNECTING);close_ok(&s,a,quiet,2);assert(rs_tick(&s,quiet,100000).action==RS_NONE);
 RSNetwork n=wake(1,3);RSTicket b=open(&s,n,100001);assert(!rs_opened(&s,a,n,RS_OK,0x64400101,1,1,1,100001));live(&s,b,n,100001);
 /* Wi-Fi-only loss: native and shell epochs are unchanged. */
 RSNetwork loss=n;loss.link=4;loss.ready=0;close_ok(&s,b,loss,100002);n.link=5;RSTicket c=open(&s,n,200000);assert(c.serial>b.serial);live(&s,c,n,200001);
 /* Suspend during partial authentication, then user stop while retiring. */
 RSNetwork q={17,9,6,0};close_ok(&s,c,q,200002);RSNetwork n2=wake(2,7);RSTicket d=open(&s,n2,300000);assert(rs_request(&s,2,0));assert(!rs_request(&s,1,1));assert(!rs_opened(&s,d,n2,RS_OK,0x64400101,1,1,1,300001));close_ok(&s,d,n2,300001);assert(rs_tick(&s,n2,400000).action==RS_NONE&&rs_view(&s,n2).state==RS_UI_OFF);
 /* User starts again without requiring a new wake. */
 assert(rs_request(&s,3,1));RSTicket e=open(&s,n2,400001);assert(!rs_opened(&s,e,n2,RS_OK,0x64400101,1,0,1,400001));RSAction z=rs_tick(&s,n2,400002);assert(z.action==RS_CLOSE);assert(!rs_closed(&s,e,1,0,1,400002));assert(rs_view(&s,n2).state==RS_UI_ERROR&&!rs_request(&s,4,1));assert(rs_tick(&s,n2,UINT64_MAX).action==RS_NONE);
 }puts("RELEASE_SERVICE_PASS 10000 cycles; manual start/stop, active suspend, Wi-Fi generation, stale completion, partial open cleanup, UI status and quarantine");}
