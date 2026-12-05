#ifndef VT_DYNAMIC_WORKER_H
#define VT_DYNAMIC_WORKER_H
#include "../4b342/native_owner.h"
#include "../4b305/scheduler.h"
/* Trusted kernel worker API; not exported to untrusted user processes.
 * Caller must already pin the authenticated launcher and ensure exclusive
 * local identity ownership, and provide actual route proof (not a flag).
 * All calls on the same worker thread. One-shot, no rearm. */
typedef int (*DWProof)(void *,uint64_t,unsigned *);
int dw_prepare(const NO_Plan *,uint32_t,const uint8_t[16],int,DWProof,void *);
int dw_config(void);
int dw_link(void);
int dw_arm(void);
int dw_step(void);
int dw_stop(void);
int dw_quiet(void);
#endif
