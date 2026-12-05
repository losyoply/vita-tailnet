#ifndef VT_STARTUP_GUARD_H
#define VT_STARTUP_GUARD_H
#include "login-protocol.h"
#include "../4b39f/handoff.h"
/* VL_SERVICE means login handed off to native initialization, not that
 * the resident control status is ready. Reopening the manager must not
 * mistake that bounded startup interval for an abandoned owner. A stale
 * record can only delay recovery, never authorize a stop or a launch. */
#define VT_STARTUP_GRACE_US 120000000ull
static inline int vt_startup_pending(const VLoginCommand *initial,const VLoginStatus *status,int launch,uint64_t now){
 return launch==LH_CHILD&&vl_command_valid(initial,now)&&initial->seq==1&&
 (initial->action==VLC_OPEN_SERVICE||initial->action==VLC_ENROLL)&&
 status&&status->phase==VL_SERVICE&&status->stamp>=initial->stamp&&status->stamp<=now&&
 now-status->stamp<VT_STARTUP_GRACE_US&&vl_valid(status,initial->session,0,status->stamp);
}
#endif
