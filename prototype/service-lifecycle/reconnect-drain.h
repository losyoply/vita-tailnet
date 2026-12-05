#ifndef VT_RECONNECT_DRAIN_H
#define VT_RECONNECT_DRAIN_H
#include "reconnect-drain-policy.h"
/* The existing transport registry is the sole permission to begin a new
 * session. A returning Rust function is not itself proof of retirement.
 * No background thread, descriptor reset, force-close or extra watchdog. */
static void sl_wait_transport(SceUID fd){
 if(peer_transport_retired||!peer_round_checked||!m90_same_epoch()||peer_active||peer_gate!=supervisor.shell_epoch||peer_native!=(int)supervisor.native_epoch||resume_abort)return;
 uint64_t start=sceKernelGetSystemTimeWide(),beat=start;
 record(fd,"transport_drain_pending",supervisor.session);
 while(m90_same_epoch()&&!resume_abort){
  if(vt_io_generation(peer_gate)){
   peer_transport_retired=1;record(fd,"transport_drain_complete",supervisor.session);return;
  }
  uint64_t now=sceKernelGetSystemTimeWide();
  int parked=!pilot_attempted&&!pilot_armed&&!pilot_changed&&!p90_retire_pending;
  if(!sl_drain_wait(parked,now>=start?now-start:UINT64_MAX))break;
  if(now<beat||now-beat>=1000000ull){if(!m86_heartbeat())break;beat=now;}
  m90_pending();sceKernelDelayThread(500000);
 }
 record(fd,"transport_drain_interrupted",supervisor.session);
}
#endif
