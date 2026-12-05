#ifndef VT_WAKE82_TICKET_H
#define VT_WAKE82_TICKET_H
#include <stdint.h>
#include <string.h>
/* Separate gate file per committed native generation. The immutable file
 * name plus exact session token prevents stale authorization on later wake.
 * Test-only filesystem handshake; production IPC will replace it. */
static inline int w82_gate(char out[96],const char *base,uint32_t epoch){
 if(!base||!epoch||(epoch&7u)!=6u)return 0;
 size_t n=strlen(base);if(n>86)return 0;memcpy(out,base,n);out[n++]='.';
 const char h[]="0123456789ABCDEF";for(unsigned i=0;i<8;i++)out[n++]=h[(epoch>>(28-i*4))&15];out[n]=0;return 1;
}
static inline void w82_hex(char *out,uint32_t n){const char h[]="0123456789ABCDEF";for(unsigned i=0;i<8;i++)out[i]=h[(n>>(28-i*4))&15];out[8]=0;}
/* Counted test fixture, not service capacity. The session loop itself has
 * no separate code path for wake 2 or wake 3. */
#define W82_TEST_SESSIONS 3u
#endif
