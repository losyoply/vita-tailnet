#ifndef VT_BG_MEMORY_AUDIT_H
#define VT_BG_MEMORY_AUDIT_H
#include <stdint.h>
#include <string.h>
/* Fixed capacity, one trusted writer. No wrap, overwrite, allocation or
 * external I/O; only compile-time numeric event labels at call sites.
 * A sealed complete memory audit is NOT durable disk evidence. */
enum { MA_CAP=65536, MA_LABEL=60 };
enum { MA_EMPTY=0, MA_OPEN, MA_SEALED, MA_FAILED };
typedef struct {unsigned state,used,epoch;uint8_t bytes[MA_CAP];} MemoryAudit;
static inline int ma_begin(MemoryAudit *a,unsigned epoch){
 if(!a||a->state!=MA_EMPTY||!epoch)return 0;
 a->used=0;a->epoch=epoch;a->state=MA_OPEN;return 1;
}
static inline int ma_record(MemoryAudit *a,const char *label,uint32_t value){
 if(!a||a->state!=MA_OPEN)return 0;
 unsigned n=0;
 if(!label)goto fail;
 while(n<=MA_LABEL&&label[n]){unsigned c=(unsigned char)label[n];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'))goto fail;n++;}
 if(!n||n>MA_LABEL||a->used>MA_CAP||n+12>MA_CAP-a->used)goto fail;
 uint8_t *p=a->bytes+a->used;memcpy(p,label,n);p[n++]='=';p[n++]='0';p[n++]='x';
 for(int i=28;i>=0;i-=4)p[n++]="0123456789abcdef"[(value>>i)&15];
 p[n++]='\n';a->used+=n;return 1;
fail:a->state=MA_FAILED;return 0;
}
static inline int ma_seal(MemoryAudit *a){if(!a||a->state!=MA_OPEN||!a->used)return 0;a->state=MA_SEALED;return 1;}
/* Only a future independent, authorized reader can export. No reset API. */
static inline int ma_read(const MemoryAudit *a,unsigned epoch,unsigned offset,void *out,unsigned cap,unsigned *n){
 if(!a||a->state!=MA_SEALED||epoch!=a->epoch||offset>a->used||!out||!n||!cap||cap>1024)return 0;
 unsigned k=a->used-offset;if(k>cap)k=cap;memcpy(out,a->bytes+offset,k);*n=k;return 1;
}
#endif
