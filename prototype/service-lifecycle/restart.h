#ifndef VT_SIMPLE_RESTART_H
#define VT_SIMPLE_RESTART_H
#include "owner.h"
#include "route-record.h"
/* Kernel-owned state; independent of user-process address space. The
 * platform manager serializes entry, pins the exact owner incarnation,
 * and performs all route writes under the same exclusive authority. */
typedef struct {
 VtOwner owner;
 VtRouteRecord routes;
} VtService;
typedef struct {
 void *ctx;
 /* Each proof refers to this generation, not merely a numeric PID. */
 int (*exited)(void *,const VtOwner *);
 /* Explicit user request only. Must be idempotent for the exact owner;
  * no force killing an unrelated process. */
 int (*request_exit)(void *,const VtOwner *);
 int (*drain)(void *,const VtOwner *);
 /* Retained interface verified parked, no live routes or alias. */
 int (*parked)(void *,const VtOwner *);
 VtRouteOps route;
} VtRestartOps;
enum VtRestartResult { VTR_START,VTR_ATTACH,VTR_WAIT,VTR_ERROR };
/* One explicit start transaction. Uses the same native route record. */
enum VtRestartResult vt_restart(VtService *,const VtRestartOps *,int fresh);
#endif
