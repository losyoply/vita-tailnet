#ifndef VT_RELEASE_RUNNER_H
#define VT_RELEASE_RUNNER_H
#include "supervisor.h"
/* Single owner, bounded callbacks. Device adapters independently fence
 * every native/socket operation against the ticket and callback epoch. */
enum { RP_PENDING,RP_DONE,RP_RETRY,RP_UNSAFE };
typedef struct {unsigned result;uint32_t ip;unsigned auth,routes,forward;} RPOpen;
typedef struct {unsigned result,retired,routes_restored,alias_safe;} RPClose;
typedef struct {
 void *ctx;
 RSNetwork (*sample)(void *);
 int (*begin)(void *,RSTicket);
 RPOpen (*poll_open)(void *,RSTicket);
 int (*step)(void *,RSTicket);
 void (*revoke)(void *,RSTicket); /* immediate fence; no route mutations */
 RPClose (*poll_close)(void *,RSTicket,RSNetwork);
} RPBackend;
typedef struct {ReleaseService svc;RPBackend backend;unsigned initialized,revoked;} ReleaseRunner;
int rp_init(ReleaseRunner *,const RPBackend *);
int rp_request(ReleaseRunner *,uint64_t,unsigned);
RSView rp_tick(ReleaseRunner *,uint64_t);
#endif
