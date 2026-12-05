#include "runner.h"
#include <string.h>
int rp_init(ReleaseRunner *r,const RPBackend *b){if(!r||!b||!b->sample||!b->begin||!b->poll_open||!b->step||!b->revoke||!b->poll_close)return 0;memset(r,0,sizeof *r);r->backend=*b;rs_init(&r->svc);r->initialized=1;return 1;}
static void revoke(ReleaseRunner *r,RSTicket t){if(!r->revoked){r->backend.revoke(r->backend.ctx,t);r->revoked=1;}}
int rp_request(ReleaseRunner *r,uint64_t cmd,unsigned on){if(!r||!r->initialized)return 0;int ok=rs_request(&r->svc,cmd,on);if(ok&&!on&&r->svc.phase==RS_RETIRE)revoke(r,r->svc.owner);return ok;}
RSView rp_tick(ReleaseRunner *r,uint64_t now){RSView empty={0};if(!r||!r->initialized)return empty;ReleaseService *s=&r->svc;RPBackend *b=&r->backend;RSNetwork n=b->sample(b->ctx);RSAction a=rs_tick(s,n,now);
 if(a.action==RS_OPEN){r->revoked=0;if(b->begin(b->ctx,a.ticket)!=0)rs_fault(s,a.ticket);}
 else if(a.action==RS_CLOSE)revoke(r,a.ticket);
 n=b->sample(b->ctx);
 if(s->phase==RS_PREPARE){RSTicket t=s->owner;RSAction next=rs_tick(s,n,now);if(next.action==RS_CLOSE)revoke(r,t);
  if(s->phase==RS_PREPARE){RPOpen p=b->poll_open(b->ctx,t);n=b->sample(b->ctx);if(p.result!=RP_PENDING){unsigned z=p.result==RP_DONE?RS_OK:p.result==RP_UNSAFE?RS_UNSAFE:RS_RETRY;rs_opened(s,t,n,z,p.ip,p.auth,p.routes,p.forward,now);}}
 }else if(s->phase==RS_ACTIVE){RSTicket t=s->owner;if(!rs_live(s,t,n)||b->step(b->ctx,t)!=0)rs_fault(s,t);}
 n=b->sample(b->ctx);
 if((s->phase==RS_PREPARE||s->phase==RS_ACTIVE)&&(n.ready!=1||s->owner.network.native!=n.native||s->owner.network.shell!=n.shell||s->owner.network.link!=n.link))rs_fault(s,s->owner);
 if(s->phase==RS_RETIRE){RSTicket t=s->owner;revoke(r,t);(void)rs_tick(s,n,now);RPClose p=b->poll_close(b->ctx,t,n);if(p.result!=RP_PENDING){unsigned ok=p.result==RP_DONE;rs_closed(s,t,ok&&p.retired,ok&&p.routes_restored,ok&&p.alias_safe,now);}}
 else if(s->phase==RS_QUARANTINE&&s->owner.serial)revoke(r,s->owner);
 return rs_view(s,n);
}
