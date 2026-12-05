#include "../release-service/ui-control.h"
#include <assert.h>
#include <stdio.h>
static int select_ok(void *ctx,const UiSelection *s){return *(int*)ctx&&ui_selection_valid(s);}
int main(void){for(unsigned i=0;i<10000;i++){UiSelection sel={.magic={'V','T','S','1'}};uint8_t key[32]={1};assert(ui_selection_toggle(&sel,key));CtConfig cfg={.seq=1,.selected=sel};ct_config_seal(&cfg);assert(ct_config_valid(&cfg));cfg.selected.keys[0][1]^=1;assert(!ct_config_valid(&cfg));
 ServiceControl svc;assert(sc_init(&svc,42,&sel));ReleaseRunner r={.initialized=1};rs_init(&r.svc);CtClient c={.client=i+1,.request=1};UiModel m={0};CtRequest q={.seq=1,.client=c.client,.issued=100,.op=CT_PROBE,.selected=sel};ct_request_seal(&q);assert(sc_request(&svc,&r,&q,101,0,0)&&!r.svc.wanted);CtStatus st;RSView v=rs_view(&r.svc,(RSNetwork){0});assert(sc_snapshot(&svc,v,0,0,101,&st));assert(ct_accept(&c,&m,&st,102));assert(!ct_accept(&c,&m,&st,102));
 q.op=CT_START;q.instance=42;q.seq=2;ct_request_seal(&q);assert(sc_request(&svc,&r,&q,102,0,0)&&r.svc.wanted);assert(!sc_request(&svc,&r,&q,102,0,0));c.request=2;assert(sc_snapshot(&svc,rs_view(&r.svc,(RSNetwork){0}),0,0,102,&st));assert(ct_accept(&c,&m,&st,103)&&m.status==UI_STARTING);st.status=UI_ON;ct_status_seal(&st);assert(!ct_status_valid(&st));
 q.op=CT_STOP;q.seq=3;q.instance=41;ct_request_seal(&q);assert(!sc_request(&svc,&r,&q,103,0,0)&&r.svc.wanted);q.instance=42;ct_request_seal(&q);assert(!sc_request(&svc,&r,&q,4000000,0,0));assert(sc_request(&svc,&r,&q,103,0,0)&&!r.svc.wanted);
 q.op=CT_SELECT;q.seq=4;q.selected.count=0;memset(q.selected.keys,0,sizeof q.selected.keys);ct_request_seal(&q);int ok=0;assert(!sc_request(&svc,&r,&q,103,select_ok,&ok)&&svc.selected.count==1);q.seq=5;ct_request_seal(&q);ok=1;assert(sc_request(&svc,&r,&q,103,select_ok,&ok)&&svc.selected.count==0);
 }puts("UI_CONTROL_PASS 10000 cycles; probe never starts VPN, stale/foreign commands rejected, explicit stop, transactional selection, truthful status");}
