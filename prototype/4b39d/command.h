#ifndef VT_BACKGROUND_COMMAND_H
#define VT_BACKGROUND_COMMAND_H
#include "../4b39c/status.h"
#include <errno.h>
/* Version 2 status packs a non-repeating per-boot session generation.
 * Requests contain the last observed status, not an address or PID. */
#define BC_MAGIC 0x43000000u
#define BC_MAX 32767u
static inline uint32_t bc_status(unsigned state,unsigned count,unsigned journal,unsigned epoch){
 if(epoch>BC_MAX||state>BS_RECOVERY_REQUIRED||count>5||journal>1)return BC_MAGIC|BS_RECOVERY_REQUIRED;
 return BC_MAGIC|(epoch<<9)|(journal<<8)|(count<<4)|state;
}
static inline unsigned bc_valid(uint32_t w){return (w&0xff000000u)==BC_MAGIC&&(w&15u)<=BS_RECOVERY_REQUIRED&&((w>>4)&15u)<=5;}
static inline unsigned bc_epoch(uint32_t w){return bc_valid(w)?(w>>9)&BC_MAX:0;}
static inline unsigned bc_state(uint32_t w){return bc_valid(w)?w&15u:BS_RECOVERY_REQUIRED;}
static inline unsigned bc_panel(uint32_t w){return bs_panel(bs_encode(bc_state(w),bc_valid(w)?(w>>4)&15u:0,0));}
static inline int bc_stop(uint32_t observed,uint32_t actual,unsigned *request){
 if(!request||!bc_valid(observed)||!bc_valid(actual)||!bc_epoch(actual)||bc_epoch(actual)!=bc_epoch(observed))return ESTALE;
 if(bc_state(observed)!=BS_CONNECTED||bc_state(actual)!=BS_CONNECTED)return EBUSY;
 *request=bc_epoch(actual);return 0;
}
#endif
