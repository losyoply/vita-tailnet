#ifndef VT_MULTI_CHANNEL_H
#define VT_MULTI_CHANNEL_H
#include "scheduler.h"
/* Experimental fixed-width wire-only IPC; serialized under an external
 * owner lock. Identity is supplied by a trusted OS adapter, never by user
 * records. The actual Vita syscall/identity adapter is NOT implemented. */
enum { CH_ABI=42,CH_CAP=4,CH_PUT=1,CH_TAKE=2,CH_TTL=240000 };
typedef struct {uint32_t abi,op,seq,len;uint64_t lease,epoch,owner;uint8_t nonce[16],key[32],bytes[MP_WIRE_MAX];} CHRecord;
_Static_assert(sizeof(CHRecord)==1544,"fixed wire ABI");
_Static_assert(offsetof(CHRecord,bytes)==88,"wire data offset");
typedef struct {uint32_t pid,thread;int title_ok;} CHIdentity;
typedef struct {int (*in)(void *,const void *,size_t);int (*out)(void *,const void *,size_t);} CHCopy;
typedef struct {uint32_t head,count,write_seq,read_seq;CHRecord slot[CH_CAP];} CHRing;
typedef struct {uint32_t ip;uint8_t key[32];CHRing rx,tx;GEvent native;} CHPeer;
typedef struct {uint64_t lease,epoch,owner,started,last;uint32_t pid,revoked,thread;unsigned active,count,cursor,turn;uint8_t nonce[16];CHPeer peer[MP_PEERS];CHRecord scratch;GEvent event;uint64_t dropped,rx_wait,tx_wait;} Channel;
int ch_open(Channel *,GManager *,const struct vr_plan *,CHIdentity,const uint8_t[16],uint64_t);
void ch_close(Channel *,GManager *);
void ch_revoke(Channel *,uint32_t pid);
int ch_user(Channel *,GManager *,const struct vr_plan *,CHIdentity,void *,size_t,const CHCopy *,uint64_t);
int ch_step(Channel *,GManager *,const struct vr_plan *,CHIdentity,uint64_t);
int ch_native(Channel *,GManager *,const struct vr_plan *,CHIdentity,uint32_t,GEvent *,uint64_t);
#include "../../resident-resume/channel_resume.h"
int ch_resume_sync(Channel *,GManager *,const struct vr_plan *,CHIdentity,uint64_t,uint32_t,ChannelResume *);
#endif
