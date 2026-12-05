#ifndef VT41_FRESH_H
#define VT41_FRESH_H
#include <stdint.h>
enum { FR_INVALID=1,FR_PIN=2,FR_CLOCK=4,FR_AGE=8,FR_IPC=16,FR_DESC=32,FR_RX=64,FR_EVENT=128,FR_TRACE=256 };
enum { FR_MAX=50,FR_PREP=10 };
static inline unsigned fr_reason(unsigned valid,int pin,uint64_t at,uint64_t now,uint32_t *age){
 *age=now<at||now-at>UINT32_MAX?UINT32_MAX:(uint32_t)(now-at);
 return (!valid?FR_INVALID:0)|(pin?FR_PIN:0)|(now<at?FR_CLOCK:0)|(*age>FR_MAX?FR_AGE:0);
}
static inline int fr_refresh(unsigned valid,uint64_t at,uint64_t now){return !valid||now<at||now-at>FR_PREP;}
#endif
