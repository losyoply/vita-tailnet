#ifndef VT_IFLIST_SCAN_H
#define VT_IFLIST_SCAN_H
#include <stdint.h>
#include <string.h>
#define STRIDE 0x140u
#define COUNT 16u
#define GUARD 64u
typedef struct {uint8_t before[GUARD],data[STRIDE*COUNT],after[GUARD];} Buffer;
static inline void prepare(Buffer *b){memset(b,0,sizeof *b);memset(b->before,0xA5,GUARD);memset(b->after,0x5A,GUARD);}
static inline int intact(const Buffer *b){for(unsigned i=0;i<GUARD;i++)if(b->before[i]!=0xA5||b->after[i]!=0x5A)return 0;return 1;}
static inline unsigned word(const uint8_t *p){return (unsigned)p[0]|((unsigned)p[1]<<8)|((unsigned)p[2]<<16)|((unsigned)p[3]<<24);}
/* Match only known interface names, never output arbitrary strings or bytes. */
static inline unsigned find_name(const uint8_t *p,const char *name,unsigned *offset){unsigned count=0;size_t n=strlen(name)+1;if(n>STRIDE)return 0;for(unsigned i=0;i+n<=STRIDE;i++)if(!memcmp(p+i,name,n)){*offset=i;count++;}return count;}
#endif
