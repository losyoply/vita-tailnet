#ifndef VT_NETWORK_PLAN_H
#define VT_NETWORK_PLAN_H
/* Public-only network plan, VTD2. Variable records, no implicit padding
 * or pointers on wire. Limits are this candidate's allocated capacities;
 * never silently drop peers or merge across denied port gaps. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
/* Six devices total, including the local Vita. */
#define NP_PEERS 5u
#define NP_RULES 32u
#define NP_HEADER 76u
#define NP_PEER_HEADER 40u
#define NP_RULE_SIZE 6u
#define NP_MAX (NP_HEADER+NP_PEERS*(NP_PEER_HEADER+NP_RULES*NP_RULE_SIZE))
typedef struct {uint8_t protocol;uint16_t first,last;} NPRange;
typedef struct {uint32_t ip;uint8_t key[32];unsigned count;NPRange rules[NP_RULES];} NPPeer;
typedef struct {uint8_t nonce[16],self[32];uint64_t owner,generation;uint32_t own,control,relay;unsigned count;NPPeer peers[NP_PEERS];} NPPlan;
static inline unsigned np_be16(const uint8_t *p){return (unsigned)p[0]<<8|p[1];}
static inline uint32_t np_be32(const uint8_t *p){return (uint32_t)np_be16(p)<<16|np_be16(p+2);}
static inline uint64_t np_le64(const uint8_t *p){uint64_t x=0;for(unsigned i=0;i<8;i++)x|=(uint64_t)p[i]<<(8*i);return x;}
static inline int np_tail(uint32_t ip){return (ip&0xffc00000u)==0x64400000u;}
static inline int np_nonzero(const uint8_t *p,unsigned n){unsigned x=0;while(n--)x|=*p++;return x!=0;}
static inline int np_decode(const uint8_t *b,size_t n,NPPlan *out){
 if(!out)return 0;
 memset(out,0,sizeof *out);
 if(!b||n<NP_HEADER||n>NP_MAX||memcmp(b,"VTD2",4)||np_be16(b+72)==0||np_be16(b+72)>NP_PEERS||np_be16(b+74))return 0;
 out->owner=np_le64(b+4);out->generation=np_le64(b+20);
 out->own=np_be32(b+28);out->control=np_be32(b+32);out->relay=np_be32(b+36);
 out->count=np_be16(b+72);memcpy(out->nonce,b+4,16);memcpy(out->self,b+40,32);
 if(!out->owner||!out->generation||out->generation==UINT64_MAX||!np_tail(out->own)||!np_nonzero(out->self,32)||!out->control||!out->relay||np_tail(out->control)||np_tail(out->relay))goto fail;
 size_t off=NP_HEADER;
 for(unsigned i=0;i<out->count;i++){
  if(n-off<NP_PEER_HEADER)goto fail;
  NPPeer *p=&out->peers[i];p->ip=np_be32(b+off);memcpy(p->key,b+off+4,32);p->count=np_be16(b+off+36);
  if(np_be16(b+off+38)||p->count>NP_RULES||!np_tail(p->ip)||p->ip==out->own||!np_nonzero(p->key,32)||!memcmp(p->key,out->self,32)||(i&&p->ip<=out->peers[i-1].ip))goto fail;
  for(unsigned j=0;j<i;j++)if(!memcmp(out->peers[j].key,p->key,32))goto fail;
  off+=NP_PEER_HEADER;
  if(n-off<p->count*NP_RULE_SIZE)goto fail;
  for(unsigned j=0;j<p->count;j++,off+=NP_RULE_SIZE){
   NPRange *r=&p->rules[j];r->protocol=b[off];r->first=np_be16(b+off+2);r->last=np_be16(b+off+4);
   if(b[off+1]||(r->protocol!=6&&r->protocol!=17)||!r->first||r->first>r->last)goto fail;
   if(j){const NPRange *prev=r-1;if(prev->protocol>r->protocol||(prev->protocol==r->protocol&&(unsigned)prev->last+1>=r->first))goto fail;}
  }
 }
 if(off==n)return 1;
fail:memset(out,0,sizeof *out);return 0;
}
#endif
