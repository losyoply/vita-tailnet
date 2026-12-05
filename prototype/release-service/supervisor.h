#ifndef VT_RELEASE_SUPERVISOR_H
#define VT_RELEASE_SUPERVISOR_H
#include <stdint.h>
#include <stddef.h>
/* Single writer: background supervisor. Power/network callbacks publish
 * independently sampled epochs to the backend, never call this state
 * machine or touch its resources. Every asynchronous completion returns
 * the exact ticket issued by the supervisor. */
enum { RS_OFF,RS_WAIT,RS_PREPARE,RS_ACTIVE,RS_RETIRE,RS_QUARANTINE };
enum { RS_UI_OFF,RS_UI_STARTING,RS_UI_ON,RS_UI_RECONNECTING,RS_UI_STOPPING,RS_UI_ERROR };
enum { RS_NONE,RS_OPEN,RS_CLOSE };
enum { RS_OK,RS_RETRY,RS_UNSAFE };
typedef struct {uint32_t native;int32_t shell;uint64_t link;unsigned ready;} RSNetwork;
typedef struct {uint64_t serial;RSNetwork network;} RSTicket;
typedef struct {unsigned action;RSTicket ticket;} RSAction;
typedef struct {unsigned phase,wanted,ever_active,retry,close_issued;uint64_t serial,command,revision,deadline;RSTicket owner;RSNetwork latest;uint32_t ip;} ReleaseService;
typedef struct {uint64_t revision;unsigned wanted,state;uint32_t ip;unsigned auth,routes,forward;} RSView;
void rs_init(ReleaseService *s);
int rs_request(ReleaseService *s,uint64_t command,unsigned on);
RSAction rs_tick(ReleaseService *s,RSNetwork sample,uint64_t now);
int rs_opened(ReleaseService *s,RSTicket ticket,RSNetwork sample,unsigned result,uint32_t ip,unsigned auth,unsigned routes,unsigned forward,uint64_t now);
int rs_closed(ReleaseService *s,RSTicket ticket,unsigned retired,unsigned routes_restored,unsigned alias_safe,uint64_t now);
int rs_fault(ReleaseService *s,RSTicket ticket);
int rs_live(const ReleaseService *s,RSTicket ticket,RSNetwork sample);
RSView rs_view(const ReleaseService *s,RSNetwork sample);
#endif
