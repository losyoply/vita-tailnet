#ifndef VT_RELEASE_DATA_PLANE_H
#define VT_RELEASE_DATA_PLANE_H
#include "packet-channel.h"
/* Dedicated native-worker owner. The hardware adapter must serialize
 * calls and recheck physical generation immediately before IO. No
 * kernel pointer or route authority crosses this interface. */
typedef struct {void *ctx;RSNetwork (*sample)(void *);int (*pull)(void *,RSTicket,uint8_t *,size_t,size_t *);int (*inject)(void *,RSTicket,const uint8_t *,size_t);} DPBackend;
typedef struct {PacketChannel channel;ME edge;DPBackend backend;RSTicket ticket;unsigned active;} ReleasePlane;
int dp_open(ReleasePlane *,RSTicket,uint32_t,const uint8_t[6],const PCPeer *,unsigned,const DPBackend *,uint64_t);
int dp_step(ReleasePlane *,uint64_t);
int dp_revoke(ReleasePlane *,RSTicket);
#endif
