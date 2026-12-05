#ifndef VT_LAN_MAILBOX_H
#define VT_LAN_MAILBOX_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#define MB_HEADER 32u
#define MB_PAYLOAD 1456u
#define MB_CAP (MB_HEADER+MB_PAYLOAD)
#define MB_STEPS 29u
#define MB_PATH 160u
enum mb_result {MB_OK=0,MB_PENDING=1,MB_INVALID=-1,MB_IO=-2,MB_EXISTS=-3};
enum mb_role {MB_KERNEL=0,MB_CARRIER=1};
typedef struct {uint8_t nonce[16];unsigned next,role,fault;} Mailbox;
static inline uint32_t mb_le32(const uint8_t *p){return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;}
static inline void mb_w32(uint8_t *p,uint32_t x){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(x>>(8*i));}
static inline int mb_nonzero(const uint8_t *p,size_t n){unsigned x=0;for(size_t i=0;i<n;i++)x|=p[i];return x!=0;}
static inline int mb_init(Mailbox *m,const uint8_t nonce[16],unsigned role){
 if(!m||!nonce||!mb_nonzero(nonce,16)||role>MB_CARRIER)return 0;
 memset(m,0,sizeof *m);memcpy(m->nonce,nonce,16);m->role=role;return 1;
}
/* 0/1 public keys; 2/3 initiation/response; 4 keepalive;
   5+ incoming/outgoing alternating known test datagrams. */
static inline unsigned mb_writer(unsigned step){return step&1u?MB_CARRIER:MB_KERNEL;}
static inline int mb_shape(unsigned step,const uint8_t *p,size_t n){
 if(!p||step>=MB_STEPS||n>MB_PAYLOAD)return 0;
 if(step<2)return n==32&&mb_nonzero(p,n);
 if(n<4)return 0;
 unsigned type=mb_le32(p);
 if(step==2)return type==1&&n==148;
 if(step==3)return type==2&&n==92;
 if(step==4)return type==4&&n==32;
 static const unsigned frames[]={64,128,256,512,1024,1434};
 unsigned ip=frames[((step-5)/2)%6]-14;
 return type==4&&(n==ip+32||n==((ip+15)&~15u)+32);
}
static inline size_t mb_encode(const Mailbox *m,const uint8_t *p,size_t n,uint8_t *out,size_t cap){
 if(!m||!out||m->fault||m->next>=MB_STEPS||mb_writer(m->next)!=m->role||!mb_shape(m->next,p,n)||cap<MB_HEADER+n)return 0;
 memset(out,0,MB_HEADER);memcpy(out,"VT30",4);memcpy(out+4,m->nonce,16);mb_w32(out+20,m->next);mb_w32(out+24,(uint32_t)n);
 memcpy(out+MB_HEADER,p,n);return MB_HEADER+n;
}
static inline int mb_decode(const Mailbox *m,const uint8_t *p,size_t n,uint8_t *out,size_t cap,size_t *len){
 if(!len)return MB_INVALID;
 *len=0;
 if(!m||!p||!out||m->fault||m->next>=MB_STEPS||mb_writer(m->next)==m->role||n<MB_HEADER||n>MB_CAP||memcmp(p,"VT30",4)||memcmp(p+4,m->nonce,16)||mb_le32(p+20)!=m->next||mb_le32(p+28))return MB_INVALID;
 size_t count=mb_le32(p+24);
 if(count!=n-MB_HEADER||count>cap||!mb_shape(m->next,p+MB_HEADER,count))return MB_INVALID;
 memcpy(out,p+MB_HEADER,count);*len=count;return MB_OK;
}
/* Names are local-only. Nonce and sequence checked in every record.
   Caller provisions an exclusive per-run directory; single writer per step. */
static inline int mb_path(const char *root,unsigned step,int partial,char out[MB_PATH]){
 if(!root||step>=MB_STEPS)return 0;
 size_t n=strlen(root);if(!n||n+16>=MB_PATH)return 0;
 memcpy(out,root,n);if(out[n-1]!='/')out[n++]='/';
 out[n++]='w';out[n++]='0'+step/10;out[n++]='0'+step%10;
 const char *s=partial?".part":".bin";memcpy(out+n,s,strlen(s)+1);return 1;
}
/* Terminal errors latch. A pending read never consumes a sequence. */
static inline int mb_commit(Mailbox *m,int rc){if(rc==MB_OK)m->next++;else if(rc!=MB_PENDING)m->fault=1;return rc;}
int mb_publish(Mailbox *,const char *,const uint8_t *,size_t);
int mb_receive(Mailbox *,const char *,uint8_t *,size_t,size_t *);
#endif
