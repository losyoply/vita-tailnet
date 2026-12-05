#include "runner.h"
#include <assert.h>
#include <stdio.h>
typedef struct {RSNetwork n;unsigned opens,steps,revokes,closes,held,fail,sleep_during_step;} Fake;
static RSNetwork sample(void *v){return ((Fake*)v)->n;}
static int begin(void *v,RSTicket t){Fake *f=v;assert(t.serial&&!f->held);f->opens++;f->held=1;return 0;}
static RPOpen poll_open(void *v,RSTicket t){Fake *f=v;assert(f->held==1&&t.serial);if(f->fail==1)return (RPOpen){RP_PENDING,0,0,0,0};return (RPOpen){RP_DONE,0x64400101,1,1,1};}
static int step(void *v,RSTicket t){Fake *f=v;assert(f->held==1&&t.serial&&f->n.ready);f->steps++;if(f->sleep_during_step){f->n=(RSNetwork){9,1,2,0};f->sleep_during_step=0;}return f->fail==2?-1:0;}
static void revoke(void *v,RSTicket t){Fake *f=v;assert(f->held==1&&t.serial);f->revokes++;f->held=2;}
static RPClose poll_close(void *v,RSTicket t,RSNetwork n){Fake *f=v;assert(f->held==2&&t.serial);if(!n.ready)return (RPClose){RP_PENDING,0,0,0};if(f->fail==3)return (RPClose){RP_UNSAFE,0,0,0};f->held=0;f->closes++;return (RPClose){RP_DONE,1,1,1};}
int main(void){for(unsigned i=0;i<10000;i++){Fake f={.n={0,0,1,1}};RPBackend b={&f,sample,begin,poll_open,step,revoke,poll_close};ReleaseRunner r;assert(rp_init(&r,&b));assert(rp_tick(&r,0).state==RS_UI_OFF&&!f.opens);assert(rp_request(&r,1,1));assert(rp_tick(&r,1).state==RS_UI_ON&&f.opens==1);f.sleep_during_step=1;assert(rp_tick(&r,2).state==RS_UI_RECONNECTING&&f.revokes==1&&f.steps==1&&!f.closes);assert(rp_tick(&r,3).state==RS_UI_RECONNECTING&&f.revokes==1&&f.opens==1&&f.steps==1);f.n=(RSNetwork){14,6,3,1};assert(rp_tick(&r,1000).state==RS_UI_RECONNECTING&&f.closes==1);assert(rp_tick(&r,2000).state==RS_UI_ON&&f.opens==2);f.fail=2;assert(rp_tick(&r,2001).state==RS_UI_RECONNECTING&&f.revokes==2&&f.closes==2);f.fail=1;assert(rp_tick(&r,4000).state==RS_UI_RECONNECTING&&f.opens==3);assert(rp_request(&r,2,0)&&f.revokes==3);assert(rp_tick(&r,4001).state==RS_UI_OFF&&f.closes==3);assert(rp_tick(&r,5000).state==RS_UI_OFF&&f.opens==3);assert(rp_request(&r,3,1));f.fail=0;assert(rp_tick(&r,5001).state==RS_UI_ON);f.fail=3;assert(rp_request(&r,4,0));assert(rp_tick(&r,5002).state==RS_UI_ERROR&&f.held==2);assert(!rp_request(&r,5,1));assert(rp_tick(&r,6000).state==RS_UI_ERROR&&f.opens==4&&f.revokes==4);}
 puts("RELEASE_RUNNER_PASS 10000 cycles; bounded dispatch, suspend mid-step, delayed cleanup until wake, retry and stop during open");}
