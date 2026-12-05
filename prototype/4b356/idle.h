#ifndef VT_IDLE_H
#define VT_IDLE_H
#include <stdint.h>
/* IFF_OACTIVE is an operational bit. V1j hardware: 0x8802 on
 * attach (prior hardware), 0x8c02 after down, with address absent,
 * Wi-Fi fallback verified and Toolbox responsive. Upstream Turbo's
 * iface_rearm.h corroborates the meaning of 0x400. Never write it
 * explicitly or ignore changes in any other flag. */
enum {VI_UP=1u,VI_RUNNING=0x40u,VI_OACTIVE=0x400u,VI_OPERATIONAL=0x441u};
static inline int vi_down_request(uint32_t initial,uint32_t current,uint16_t *out){if(!out||initial>UINT16_MAX||current>UINT16_MAX||(initial&(VI_UP|VI_RUNNING))||((initial^current)&~VI_OPERATIONAL))return 0;*out=(uint16_t)(current&~VI_UP);return 1;}
static inline int vi_down_verified(uint32_t initial,uint32_t actual){return initial<=UINT16_MAX&&actual<=UINT16_MAX&&!(initial&(VI_UP|VI_RUNNING))&&!(actual&(VI_UP|VI_RUNNING))&&!((initial^actual)&~VI_OACTIVE);}
#endif
