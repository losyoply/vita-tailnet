#ifndef VT_RELEASE_PACKET_CHANNEL_H
#define VT_RELEASE_PACKET_CHANNEL_H
#include "supervisor.h"
#include "../4b413/generated/edge-burst.h"
#include "../4b413/generated/outbound.h"
#include "../4b413/generated/tcp_reply.h"
#include "../4b413/generated/udp_reply.h"
/* Serialized by the native worker/IPC owner lock. The transport-side
 * caller MUST verify WireGuard authentication and matching peer key before
 * pc_receive; the channel cannot authenticate plaintext by itself. No
 * keys or routes are created here. Each new ticket wipes old state. */
enum { PC_DEPTH=4, PC_RULES=32 };
typedef struct {uint8_t proto;uint16_t first,last;} PCRule;
typedef struct {uint32_t ip;uint8_t key[32];unsigned count;PCRule rule[PC_RULES];} PCPeer;
typedef struct {uint16_t len;uint8_t data[TF_MTU];} PCPacket;
typedef struct {unsigned head,count;PCPacket slots[PC_DEPTH];} PCRing;
typedef struct {PCPeer peer;PCRing tx,rx;unsigned sending;struct ur_entry udp[UR_COUNT],replies[UR_COUNT];struct of_tcp tcp[OF_TCP_COUNT];struct tr_entry reverse[TR_COUNT];} PCLane;
typedef struct {RSTicket ticket;uint64_t last_serial;uint32_t own;unsigned count,active;PCLane lane[ME_N];} PacketChannel;
int pc_open(PacketChannel *,RSTicket,uint32_t,const PCPeer *,unsigned);
int pc_live(const PacketChannel *,RSTicket,RSNetwork);
int pc_offer(PacketChannel *,RSTicket,RSNetwork,const uint8_t *,size_t);
int pc_send(PacketChannel *,RSTicket,RSNetwork,unsigned,const uint8_t[32],uint8_t *,size_t,size_t *,uint64_t);
enum { PC_SENT,PC_RETRY,PC_DROP };
int pc_sent(PacketChannel *,RSTicket,RSNetwork,unsigned,const uint8_t[32],unsigned,uint64_t);
int pc_receive(PacketChannel *,RSTicket,RSNetwork,unsigned,const uint8_t[32],const uint8_t *,size_t,uint64_t);
int pc_take(PacketChannel *,RSTicket,RSNetwork,unsigned,uint8_t *,size_t,size_t *);
int pc_revoke(PacketChannel *,RSTicket);
#endif
