#ifndef VT_MULTI_USER_H
#define VT_MULTI_USER_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
/* Plain fixed-width user ABI. Deliberately independent of kernel headers. */
enum { U_ABI=42,U_PEERS=5,U_WIRE=1456,U_PUT=1,U_TAKE=2,U_OK=0,U_WAIT=1,U_BUSY=2,U_ERR=-1,U_STOP=-2,U_STALL=5000,U_TTL=240000 };
typedef struct {uint32_t abi,op,seq,len;uint64_t lease,epoch,owner;uint8_t nonce[16],key[32],bytes[U_WIRE];} URecord;
typedef struct {uint32_t abi,size;uint8_t nonce[16];uint64_t lease,epoch,owner;uint32_t count,reserved;uint8_t key[U_PEERS][32];} UBind;
_Static_assert(sizeof(URecord)==1544&&offsetof(URecord,bytes)==88,"record ABI");
_Static_assert(sizeof(UBind)==216&&offsetof(UBind,key)==56,"bind ABI");
typedef struct {void *ctx;int (*bind)(void *,UBind *);int (*exchange)(void *,URecord *);int (*close)(void *);int (*stop)(void *);int (*recv)(void *,unsigned,uint8_t *,size_t,size_t *);int (*send)(void *,unsigned,const uint8_t *,size_t);} UBackend;
typedef struct {size_t len;uint64_t since;uint8_t bytes[U_WIRE];} UStage;
typedef struct {uint32_t put,take;UStage rx,tx;uint64_t received,sent,waits;} ULane;
typedef struct {UBackend b;UBind bind;URecord scratch;uint8_t nonce[16],keys[U_PEERS][32];uint64_t start,last,lease,epoch,owner;ULane lane[U_PEERS];unsigned state,cursor,turn,fault_peer,fault_stage;int fault_rc;unsigned close_needed,count;} UPump;
int u_init(UPump *,const UBackend *,const uint8_t[16],const uint8_t keys[U_PEERS][32],uint64_t);
/* Same fixed wire ABI; count=1 requires an all-zero unused key slot. */
int u_init_count(UPump *,const UBackend *,const uint8_t[16],const uint8_t keys[U_PEERS][32],unsigned,uint64_t);
int u_bind(UPump *,uint64_t);
int u_step(UPump *,uint64_t);
int u_close(UPump *);
int u_idle(const UPump *);
#include "../../resident-resume/channel_resume.h"
int u_resume_sync(UPump *,const ChannelResume *,uint32_t,uint64_t);
#endif
