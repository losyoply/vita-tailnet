#include "forward-route.h"
#include "probe.h"
#include <errno.h>
static int same(FFToken a,FFToken b){return a.serial==b.serial&&a.native==b.native&&a.shell==b.shell;}
static int valid(const FRPlan *p){
 if(!p||!p->token.serial||p->token.shell<0||!dr_tail(p->own)||!p->control||dr_tail(p->control)||!nu_valid(&p->relays)||!p->count||p->count>ME_N||!p->wifi||!p->virt||p->virt>65535||p->wifi==p->virt)return 0;
 for(unsigned i=0;i<p->count;i++)if(!dr_tail(p->peers[i])||p->peers[i]==p->own||(i&&p->peers[i]<=p->peers[i-1]))return 0;
 return 1;
}
static int owner(FreshRoute *r){return r->proof.owner(r->proof.ctx,&r->plan)==1;}
static int alias(FreshRoute *r,int present){return r->proof.alias(r->proof.ctx,&r->plan,present)==1;}
static int quiet(FreshRoute *r){return r->proof.quiesced(r->proof.ctx,r->plan.token)==1;}
static int route_guard(void *v,const HRSpec *s,int quiescent){
 FreshRoute *r=v;if(!r||!s||(r->state!=FR_CAPTURED&&r->state!=FR_LIVE)||!owner(r)||!alias(r,1)||(quiescent&&!quiet(r)))return 0;
 for(unsigned i=0;i<r->plan.count;i++)if(s==&r->routes[i].spec)return s->owner==r->plan.token.serial&&s->own==r->plan.own&&s->peer==r->plan.peers[i]&&s->wifi==r->plan.wifi&&s->virt==r->plan.virt;
 return 0;
}
int fr_capture(FreshRoute *r,const FRPlan *p,const FRProof *proof){
 if(!r||!valid(p)||!proof||!proof->owner||!proof->alias||!proof->quiesced)return EINVAL;
 if(r->state!=FR_EMPTY&&r->state!=FR_PARKED)return EBUSY;
 if(r->state==FR_PARKED&&(!np_real_wake(r->plan.token.native,p->token.native)||p->token.shell<=r->plan.token.shell||(p->token.shell&3)!=2||p->token.serial<=r->plan.token.serial))return ESTALE;
 if(proof->owner(proof->ctx,p)!=1||proof->alias(proof->ctx,p,0)!=1||proof->quiesced(proof->ctx,p->token)!=1)return EACCES;
 /* Preflight every route before allowing any alias or route mutation.
  * Keep the previous parked record intact if the new snapshot fails. */
 FreshRoute n={.plan=*p,.proof=*proof,.state=FR_CAPTURED};
 for(unsigned i=0;i<p->count;i++){
  HRVita *h=&n.routes[i];h->spec=(HRSpec){p->own,p->peers[i],p->wifi,p->virt,p->token.serial};h->control=p->control;h->relay=p->relays.ip[0];h->relays=p->relays;
  Detail d={0};int rc=vt_host_route_capture(h,&d);if(rc||h->spec.wifi!=p->wifi||(i&&!mr_same(&n.routes[0].baseline,&d)))return rc?rc:ESTALE;
 }
 if(!owner(&n)||!alias(&n,0)||!quiet(&n))return ESTALE;
 *r=n;for(unsigned i=0;i<p->count;i++){r->routes[i].guard=route_guard;r->routes[i].ctx=r;}return 0;
}
/* Retire exact owned routes only. Unknown state is terminal for this
 * instance: never retry a deletion against a possibly foreign route. */
static int remove_all(FreshRoute *r){
 if(!owner(r)||!alias(r,1)||!quiet(r)){r->state=FR_QUARANTINED;return ESTALE;}
 int err=0;for(unsigned j=r->plan.count;j;j--){HRVita *h=&r->routes[j-1];
  if(h->state==HR_LIVE){int rc=vt_host_route_remove(h);if(rc&&!err)err=rc;}
  if(h->state!=HR_NEW&&h->state!=HR_CLOSED){if(!err)err=ESTALE;continue;}
  if(vt_host_route_peer_fallback(h)&&!err)err=ESTALE;
 }
 if(!owner(r)||!quiet(r)||err){r->state=FR_QUARANTINED;return err?err:ESTALE;}
 r->state=FR_PARKED;return 0;
}
int fr_install(FreshRoute *r,FFToken t){
 if(!r||r->state!=FR_CAPTURED||!same(t,r->plan.token)||!owner(r)||!alias(r,1)||!quiet(r))return EACCES;
 for(unsigned i=0;i<r->plan.count;i++)if(vt_host_route_peer_fallback(&r->routes[i]))return ESTALE;
 for(unsigned i=0;i<r->plan.count;i++){
  int rc=vt_host_route_add(&r->routes[i]);if(rc||r->routes[i].state!=HR_LIVE){int undo=remove_all(r);return undo?undo:rc?rc:EIO;}
 }
 if(!owner(r)||!alias(r,1)||!quiet(r)){r->state=FR_QUARANTINED;return ESTALE;}
 r->state=FR_LIVE;return 0;
}
int fr_live(FreshRoute *r,FFToken t){
 if(!r||r->state!=FR_LIVE||!same(t,r->plan.token)||!owner(r)||!alias(r,1))return ESTALE;
 for(unsigned i=0;i<r->plan.count;i++)if(vt_host_route_live(&r->routes[i]))return ESTALE;
 return owner(r)&&alias(r,1)?0:ESTALE;
}
int fr_park(FreshRoute *r,FFToken t){
 if(!r||!same(t,r->plan.token)||r->state!=FR_LIVE)return ESTALE;
 if(!quiet(r))return EBUSY;
 return remove_all(r);
}
