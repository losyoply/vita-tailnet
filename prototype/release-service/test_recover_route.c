/* Reuse the original route mock backend with a new all-route retirement
 * preflight. Check that an uncertain second peer cannot cause first-peer
 * deletion. This tests policy/guard wiring, not firmware route syscalls. */
#define main original_route_test
#include "../native-sleep-isolated/test_forward_route.c"
#undef main
#include "recover-route.h"
static unsigned preflight_count,fail_peer;
int vt_host_route_retire_preflight(HRVita *h){preflight_count++;if(h->spec.peer==fail_peer)return ESTALE;return h->state==HR_LIVE&&h->guard(h->ctx,&h->spec,1)?0:ESTALE;}
int main(void){FRProof proof={&m,owner,alias,quiet};for(unsigned i=0;i<10000;i++){
 FreshRoute r={0};FFToken t={0,0,1},next={14,6,2};FRPlan p=plan(t);m=(Mock){.token=t,.active=1,.quiet=1};assert(!fr_capture(&r,&p,&proof));m.alias=1;assert(!fr_install(&r,t));
 preflight_count=0;fail_peer=p.peers[1];assert(fr_recover_park(&r,next)==ESTALE&&!m.deletes&&!preflight_count);m.quiet=0;assert(fr_recover_park(&r,t)==EACCES&&!m.deletes);m.quiet=1;assert(fr_recover_park(&r,t)==ESTALE&&preflight_count==2&&!m.deletes&&r.state==FR_QUARANTINED);
 r=(FreshRoute){0};m=(Mock){.token=t,.active=1,.quiet=1};assert(!fr_capture(&r,&p,&proof));m.alias=1;assert(!fr_install(&r,t));preflight_count=0;fail_peer=0;assert(!fr_recover_park(&r,t)&&preflight_count==2&&m.deletes==2&&r.state==FR_PARKED);m.alias=0;m.token=next;p=plan(next);assert(!fr_capture(&r,&p,&proof));assert(fr_install(&r,t)==EACCES);m.alias=1;assert(!fr_install(&r,next));assert(!fr_live(&r,next));
 }puts("RECOVER_ROUTE_PASS 10000 cycles; all-route preflight, foreign second peer, stale ticket, live worker, fresh rearm");}
