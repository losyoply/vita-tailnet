#ifndef VT_LAN_CONTRACT_H
#define VT_LAN_CONTRACT_H
#include "mailbox.h"
#define LAN_DIR "ux0:data/vita-tailnet-lan30"
#define LAN_PROVISION "ux0:data/vita-tailnet-provision-30.bin"
#define LAN_PEER_READY "ux0:data/vita-tailnet-peerready-30.txt"
#define LAN_READY_VALUE "VT30-PEER-READY\n"
#define LAN_LOCAL 0xc0a83220u
#define LAN_PEER 0xc0a832f1u
#define LAN_LOCAL_PORT 48243u
#define LAN_PEER_PORT 48244u
#define LAN_WIFI_INDEX 3u
#define PROVISION_SIZE 64u
/* Test-only current LAN endpoints, independently rechecked before use. */
typedef struct {uint8_t nonce[16],peer_key[32];} Provision;
static inline int provision_decode(const uint8_t *b,size_t n,Provision *p){
 if(!b||!p||n!=PROVISION_SIZE||memcmp(b,"VTP0",4)||!mb_nonzero(b+4,16)||!mb_nonzero(b+32,32)||mb_le32(b+20)!=LAN_LOCAL||mb_le32(b+24)!=LAN_PEER||mb_le32(b+28)!=((LAN_PEER_PORT<<16)|LAN_LOCAL_PORT))return 0;
 memcpy(p->nonce,b+4,16);memcpy(p->peer_key,b+32,32);return 1;
}
#endif
