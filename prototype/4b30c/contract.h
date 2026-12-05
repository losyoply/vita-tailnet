#ifndef VT41_CONTRACT_H
#define VT41_CONTRACT_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
/* Diagnostic provisioning: fixed records, exact peer order and test scope.
 * Trusted local coordinator only. Nonce correlates a run, NOT authentication.
 * Private key never appears in a file or user record. */
enum { PV_SIZE=84, PUB_SIZE=52, GATE_SIZE=24, PV_BODY=65536, PV_UDP_N=64, PV_UDP_BYTES=34698, DONE_SIZE=76 };
#define PV_LOCAL 0xc612e601u
#define PV_A 0xc612e602u
#define PV_B 0xc612e603u
typedef struct {uint8_t nonce[16],keys[2][32];} PV;
static inline int pv_nonzero(const uint8_t *p,size_t n){unsigned a=0;while(n--)a|=*p++;return a!=0;}
static inline uint32_t pv_u32(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static inline void pv_w32(uint8_t *p,uint32_t x){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(x>>(i*8));}
static inline int pv_decode(const uint8_t *b,size_t n,PV *p){if(!p)return 0;memset(p,0,sizeof *p);if(!b||n!=PV_SIZE||memcmp(b,"V41P",4)||!pv_nonzero(b+4,16)||!pv_nonzero(b+20,32)||!pv_nonzero(b+52,32)||!memcmp(b+20,b+52,32))return 0;memcpy(p->nonce,b+4,16);memcpy(p->keys,b+20,64);return 1;}
static inline int pv_public(const PV *p,const uint8_t key[32],uint8_t b[PUB_SIZE]){memset(b,0,PUB_SIZE);if(!p||!key||!pv_nonzero(p->nonce,16)||!pv_nonzero(key,32)||!memcmp(key,p->keys[0],32)||!memcmp(key,p->keys[1],32))return 0;memcpy(b,"V41K",4);memcpy(b+4,p->nonce,16);memcpy(b+20,key,32);return 1;}
enum { G_PREPARE=1,G_CONFIG=2,G_LINK=3,G_RUN=4,G_STOP=5,G_CLEAN=6 };
static inline int pv_gate(const uint8_t *b,size_t n,const PV *p,unsigned phase){return b&&p&&phase>=G_PREPARE&&phase<=G_CLEAN&&n==GATE_SIZE&&!memcmp(b,"V41G",4)&&pv_nonzero(p->nonce,16)&&!memcmp(b+4,p->nonce,16)&&pv_u32(b+20)==phase;}
/* Per-peer independent application completion record. Both TCP byte
 * counts, UDP datagram counts and byte counts, exact key. */
static inline int pv_done(const uint8_t *b,size_t n,const PV *p,unsigned i){if(!p||!b||i>=2||n!=DONE_SIZE||memcmp(b,"V41D",4)||memcmp(b+4,p->nonce,16)||memcmp(b+20,p->keys[i],32))return 0;return pv_u32(b+52)==PV_BODY&&pv_u32(b+56)==PV_BODY&&pv_u32(b+60)==PV_UDP_N&&pv_u32(b+64)==PV_UDP_N&&pv_u32(b+68)==PV_UDP_BYTES&&pv_u32(b+72)==PV_UDP_BYTES;}
/* Close evidence is separate from payload report: same nonce and key,
 * independently observed orderly TCP EOF and close. */
static inline int pv_closed(const uint8_t *b,size_t n,const PV *p,unsigned i){return b&&p&&i<2&&n==PUB_SIZE&&!memcmp(b,"V41C",4)&&!memcmp(b+4,p->nonce,16)&&!memcmp(b+20,p->keys[i],32);}
#endif
