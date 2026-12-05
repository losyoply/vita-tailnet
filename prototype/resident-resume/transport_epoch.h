#ifndef VT_TRANSPORT_EPOCH_H
#define VT_TRANSPORT_EPOCH_H
#include <stdint.h>
#include "../4b40d/io_admission.h"
/* Serialized by the existing thread registry lock. A transport incarnation
 * is distinct from the firmware wake word (Wi-Fi can reconnect without a
 * wake). Only the main owner may publish it, after dropping its old sockets.
 * Network-using workers must be joined/deleted; a pure CPU worker can stay,
 * but is permanently fenced from all later socket incarnations. */
enum { TXE_CAP=32 };
typedef struct {int id;uint32_t serial;unsigned used_io;} TxEpochThread;
typedef struct {int main,wake;uint32_t serial;TxEpochThread slots[TXE_CAP];} TxEpoch;
static inline int txe_find(const TxEpoch *s,int id){
 if(id<=0)return -1;
 for(int i=0;i<TXE_CAP;i++)if(s->slots[i].id==id)return i;
 return -1;
}
static inline int txe_slot(const TxEpoch *s){for(int i=0;i<TXE_CAP;i++)if(!s->slots[i].id)return i;return -1;}
static inline int txe_current(const TxEpoch *s,int id){
 int i=txe_find(s,id);
 return s->main>0&&(id==s->main||(i>=0&&s->slots[i].serial==s->serial));
}
static inline int txe_add(TxEpoch *s,int creator,int id){
 int i=txe_slot(s);if(i<0||id<=0||id==s->main||txe_find(s,id)>=0||(s->main&&!txe_current(s,creator)))return 0;
 s->slots[i]=(TxEpochThread){.id=id,.serial=s->serial};return 1;
}
static inline void txe_deleted(TxEpoch *s,int id){int i=txe_find(s,id);if(i>=0)s->slots[i]=(TxEpochThread){0};}
static inline int txe_publish(TxEpoch *s,int main,int wake){
 if(main<=0||wake<0||(s->main&&(s->main!=main||wake<s->wake))||s->serial==UINT32_MAX)return 0;
 /* An in-flight syscall also marks used_io before releasing the lock.
  * Until its exact thread disappears, no new descriptor can be allocated. */
 for(int i=0;i<TXE_CAP;i++)if(s->slots[i].id&&s->slots[i].used_io)return 0;
 s->main=main;s->wake=wake;++s->serial;return 1;
}
static inline int txe_admit(TxEpoch *s,int id,int gate,int cleanup){
 if(!txe_current(s,id))return IO_DENY;
 int rc=io_admit(gate,s->wake,cleanup);
 if(rc==IO_ALLOW&&id!=s->main){int i=txe_find(s,id);if(i<0)return IO_DENY;s->slots[i].used_io=1;}
 return rc;
}
#endif
