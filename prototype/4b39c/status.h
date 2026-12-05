#ifndef VT_BG_STATUS_H
#define VT_BG_STATUS_H
#include <stdint.h>
#include <string.h>
/* One atomic public status word; no addresses, pointers or secrets.
 * Separate from the data-owner syscalls. Only the designated UI and
 * background main threads may observe it. */
enum { BS_OFF,BS_STARTING,BS_CONNECTED,BS_STOPPING,BS_RESTORED,BS_RECOVERY_REQUIRED };
enum { BS_ABI=0x42530000u };
static inline int bs_ui_title(const char *title){return title&&!memcmp(title,"VTBG00003",10);}
static inline uint32_t bs_encode(unsigned state,unsigned count,unsigned journal){
 if(state>BS_RECOVERY_REQUIRED||count>5||journal>1)return BS_ABI|BS_RECOVERY_REQUIRED;
 return BS_ABI|state|(count<<4)|(journal<<8);
}
static inline unsigned bs_state(uint32_t v){return (v&0xfffffe00u)==BS_ABI&&(v&15u)<=BS_RECOVERY_REQUIRED&&((v>>4)&15u)<=5?v&15u:BS_RECOVERY_REQUIRED;}
/* Existing panel state values: 8=disconnected, 5=connecting,
 * 6=connected, 7=stopping, 9=new recovery-required panel. */
static inline unsigned bs_panel(uint32_t v){switch(bs_state(v)){case BS_OFF:case BS_RESTORED:return 8;case BS_STARTING:return 5;case BS_CONNECTED:return 6;case BS_STOPPING:return 7;default:return 9;}}
#endif
