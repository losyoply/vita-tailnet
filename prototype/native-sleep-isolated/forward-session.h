#ifndef VT_FRESH_FORWARD_SESSION_H
#define VT_FRESH_FORWARD_SESSION_H
#include "../4b413/generated/edge-burst.h"
/* Adapter for the proven Ethernet/IP edge. A single native worker owns
 * this struct; a power callback only changes the external atomic epoch.
 * Backend callbacks must independently authenticate the selected NetMap,
 * verify exact /32 routes and native ownership, and fence their I/O.
 * No firmware calls or route changes are hidden in this adapter. */
enum { FF_IDLE,FF_LIVE,FF_RETIRING,FF_PARKED,FF_FAILED };
typedef struct {uint32_t native;int shell;uint64_t serial;} FFToken;
typedef struct {
 void *ctx;
 int (*ready)(void *,FFToken); /* current native + shell epoch, routes, authenticated carrier */
 int (*retired)(void *,FFToken); /* old transport threads, native I/O and pending queues gone */
 int (*pull)(void *,FFToken,uint8_t *,size_t,size_t *);
 int (*inject)(void *,FFToken,const uint8_t *,size_t);
 int (*offer)(void *,FFToken,const uint8_t *,size_t);
 int (*take)(void *,FFToken,unsigned,uint8_t *,size_t,size_t *);
} FFBackend;
typedef struct {ME edge;FFBackend io;FFToken token;unsigned state;} FreshForward;
int ff_start(FreshForward *,const FFBackend *,FFToken,uint32_t,const uint8_t[6],const uint32_t[ME_N],const uint8_t[ME_N][6],unsigned,uint64_t);
int ff_step(FreshForward *,FFToken,uint64_t);
int ff_park(FreshForward *,FFToken);
int ff_retire(FreshForward *,FFToken);
#endif
