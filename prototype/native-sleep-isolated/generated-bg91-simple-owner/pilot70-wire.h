#ifndef VT_PILOT69_WIRE_H
#define VT_PILOT69_WIRE_H
#include <stdint.h>
#include <string.h>
#include "../../release-service/wake82-ticket.h"
/* First live forwarding acceptance: one selected peer, one exact UDP
 * request/reply, a 22-byte nonce. Ethernet frame is the already verified
 * 64-byte allocator size; no arbitrary incoming packet admission. */
enum { P69_START=1,P69_TAKE=2,P69_PUT=3,P69_STOP=4,P69_STATUS=5,P71_ACK=6,P81_RETIRED=7,P86_HEARTBEAT=8,P86_REARM=9,P90_WAKE_STATE=10,P96_ROUTE_BEGIN=11,P96_ROUTE_COMMIT=12,P96_ROUTE_CLEAR=13,P97_RECOVER_ROUTES=14,P97_RECOVERY_INFO=15,P97_VERIFY_PARKED=16,P97_CLAIM_RETAINED=17,P97_QUERY_RETAINED=18,P97_MARK_PARKED=19,P69_LEN=1420,P69_BODY=22,P69_LOCAL_PORT=48251,P69_PEER_PORT=48252 };
typedef struct {uint32_t op,epoch,own,peer,len,shell,session;uint8_t nonce[P69_BODY],pad[2],ip[P69_LEN],key[32];} P69Message;
_Static_assert(sizeof(P69Message)==1504,"pilot ABI");
static inline unsigned p69_u16(const uint8_t *p){return ((unsigned)p[0]<<8)|p[1];}
static inline uint32_t p69_u32(const uint8_t *p){return (uint32_t)p69_u16(p)<<16|p69_u16(p+2);}
static inline int p69_ip(const uint8_t *p,unsigned n,const P69Message *s,int incoming){
 return p&&s&&n>=28&&n<=1280&&p[0]==0x45&&p69_u16(p+2)==n&&!(p69_u16(p+6)&0xbfff)&&p[8]&&(p[9]==6||p[9]==17)&&p69_u32(p+12)==(incoming?s->peer:s->own)&&p69_u32(p+16)==(incoming?s->own:s->peer);
}
static inline int p69_start_valid(const P69Message *s){if(!s||s->op!=P69_START||s->len||s->own==s->peer||(s->own&0xffc00000u)!=0x64400000u||(s->peer&0xffc00000u)!=0x64400000u)return 0;unsigned nz=0;for(unsigned i=0;i<P69_BODY;i++)nz|=s->nonce[i];return nz!=0;}
static inline int p69_same(const P69Message *a,const P69Message *b){return a->epoch==b->epoch&&a->shell==b->shell&&a->session==b->session&&a->own==b->own&&!memcmp(a->nonce,b->nonce,P69_BODY);}
#endif
