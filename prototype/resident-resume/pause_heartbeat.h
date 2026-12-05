#ifndef VT_PAUSE_HEARTBEAT_H
#define VT_PAUSE_HEARTBEAT_H
#include <errno.h>
/* Distinguish a genuine OS power transition from arbitrary heartbeat or
 * reporter failure. A pause is never an authorization to run payload IO. */
enum { PH_OK, PH_PAUSE, PH_FAIL };
#define PH_TICK_PAUSED 9
static inline int ph_changed(int gate,int owner){
 return gate==-EAGAIN||(gate>=0&&gate!=owner);
}
static inline int ph_result(int before,int after,int owner,int rc){
 if(ph_changed(before,owner)||ph_changed(after,owner))return PH_PAUSE;
 return before<0||after<0||rc?PH_FAIL:PH_OK;
}
#endif
