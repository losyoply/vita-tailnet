#ifndef VT_CHANNEL_RESUME_H
#define VT_CHANNEL_RESUME_H
#include <stdint.h>
#include <string.h>
/* Same native owner and channel lease, a new wake boundary. The kernel
 * publishes the next accepted PUT/TAKE positions after discarding staged
 * ciphertext. Never reset WireGuard counters or authorize traffic here. */
enum { CR_ABI=0x43525331, CR_PEERS=5 };
typedef struct {
 uint32_t abi,wake,count,reserved;
 uint64_t lease,epoch,owner;
 uint8_t nonce[16];
 uint32_t put[CR_PEERS],take[CR_PEERS];
} ChannelResume;
_Static_assert(sizeof(ChannelResume)==96,"fixed channel resume ABI");
static inline int cr_valid(const ChannelResume *r,uint32_t wake,unsigned count,uint64_t lease,uint64_t epoch,uint64_t owner,const uint8_t nonce[16]){
 if(!r||r->abi!=CR_ABI||!wake||(wake&3u)!=2u||r->wake!=wake||!count||count>CR_PEERS||r->count!=count||r->reserved||!lease||!epoch||!owner||r->lease!=lease||r->epoch!=epoch||r->owner!=owner||memcmp(r->nonce,nonce,16))return 0;
 for(unsigned i=0;i<CR_PEERS;i++)if(i<count?(r->put[i]==UINT32_MAX||r->take[i]==UINT32_MAX):(r->put[i]||r->take[i]))return 0;
 return 1;
}
#endif
