#include <assert.h>
#include <stdint.h>
#include <stdio.h>
typedef int SceUID;
static unsigned peer_transport_retired,peer_round_checked,peer_active,resume_abort;
static unsigned pilot_attempted,pilot_armed,pilot_changed,p90_retire_pending;
static int peer_gate,peer_native;
static struct { unsigned session,native_epoch;int shell_epoch; } supervisor;
static uint64_t now;
static int live,checks,delays,ready_at,interrupt_at,beats,fail_beat;
static int m90_same_epoch(void){return live;}
static int vt_io_generation(int gate){assert(gate==peer_gate);++checks;return ready_at>0&&checks>=ready_at;}
static uint64_t sceKernelGetSystemTimeWide(void){return now;}
static int m86_heartbeat(void){++beats;return !fail_beat;}
static void m90_pending(void){}
static void sceKernelDelayThread(unsigned us){assert(us==500000);now+=us;++delays;if(interrupt_at&&delays==interrupt_at)live=0;}
static int record(SceUID fd,const char *s,unsigned v){(void)fd;(void)s;assert(v==supervisor.session);return 1;}
#include "reconnect-drain.h"
static void reset(void){peer_transport_retired=peer_active=resume_abort=pilot_attempted=pilot_armed=pilot_changed=p90_retire_pending=0;peer_round_checked=1;supervisor.session=2;supervisor.native_epoch=14;supervisor.shell_epoch=6;peer_gate=6;peer_native=14;now=100;live=1;checks=delays=ready_at=interrupt_at=beats=fail_beat=0;}
int main(void){
 reset();ready_at=3;sl_wait_transport(1);assert(peer_transport_retired&&checks==3&&delays==2);
 reset();ready_at=45;sl_wait_transport(1);assert(peer_transport_retired&&now>15000000&&beats>0);
 reset();pilot_changed=1;ready_at=45;sl_wait_transport(1);assert(!peer_transport_retired&&delays==30);
 reset();interrupt_at=4;sl_wait_transport(1);assert(!peer_transport_retired&&delays==4);
 reset();fail_beat=1;sl_wait_transport(1);assert(!peer_transport_retired&&beats==1);
 reset();resume_abort=1;sl_wait_transport(1);assert(!checks);
 reset();peer_gate=2;sl_wait_transport(1);assert(!checks);
 reset();peer_transport_retired=1;sl_wait_transport(1);assert(!checks);
 reset();peer_round_checked=0;sl_wait_transport(1);assert(!checks);
 puts("RECONNECT_DRAIN_PASS 9 scenarios");return 0;
}
