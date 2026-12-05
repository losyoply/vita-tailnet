#ifndef VT_MULTI_NATIVE_EDGE_H
#define VT_MULTI_NATIVE_EDGE_H
#include "../../4b305/packet.h"
enum { ME_N=5,ME_STALL=5000,ME_DEPTH=8 };
typedef struct {void *ctx;int (*guard)(void *,uint64_t);int (*pull)(void *,uint8_t *,size_t,size_t *);int (*inject)(void *,const uint8_t *,size_t);int (*offer)(void *,const uint8_t *,size_t);int (*take)(void *,unsigned,uint8_t *,size_t,size_t *);} MEIO;
typedef struct {uint16_t len;uint64_t since;uint8_t bytes[TF_MTU];} MESlot;
typedef struct {uint32_t ip;uint8_t mac[6];unsigned head,count,high;MESlot queue[ME_DEPTH];uint64_t offered,injected,dropped,arp,waits;} MEPeer;
typedef struct {MEIO io;uint32_t local;uint64_t owner,last;uint8_t mac[6];MEPeer peer[ME_N];uint8_t frame[TF_MAX],ip[TF_MTU];unsigned active,turn,fault,count,closing,reject_reason,reject_length,reject_type;uint64_t rejected,paused,policy_drops,cancelled;} ME;
int me_start(ME *,const MEIO *,uint64_t,uint32_t,const uint8_t[6],const uint32_t[ME_N],const uint8_t[ME_N][6],uint64_t);
int me_start_count(ME *,const MEIO *,uint64_t,uint32_t,const uint8_t[6],const uint32_t[ME_N],const uint8_t[ME_N][6],unsigned,uint64_t);
int me_step(ME *,uint64_t);
void me_stop(ME *);
int me_idle(const ME *);
int me_cancel_pending(ME *);
#endif
