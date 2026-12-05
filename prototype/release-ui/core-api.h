#ifndef VT_RELEASE_CORE_API_H
#define VT_RELEASE_CORE_API_H
/* Published only by a strongly linked user module after loader resolution. */
typedef struct {int (*status)(void),(*launch_state)(void),(*handoff)(unsigned,unsigned),(*audit)(void),(*start_bg)(int);
#ifdef VT_SERVICE_CLI
 int (*request_stop)(unsigned),(*reap)(void);
#endif
} RcCoreApi;
#endif
