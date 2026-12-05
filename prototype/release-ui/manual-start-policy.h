#ifndef VT_MANUAL_START_POLICY_H
#define VT_MANUAL_START_POLICY_H
#include <stdint.h>
#include "../4b39d/command.h"
#include "../4b39f/handoff.h"
enum { MS_WAIT,MS_ATTACH,MS_STOP,MS_START,MS_FAIL };
/* Only called within a user-initiated transaction. Idle ownership alone
 * is insufficient: require clean native state and no outstanding audit. */
static inline unsigned ms_decide(unsigned stopping,unsigned verified,int launch,uint32_t raw,int audit,uint64_t elapsed){
 if(!stopping&&verified)return MS_ATTACH;
 if(!bc_valid(raw)||launch<0||audit<0)return MS_FAIL;
 if(launch==LH_IDLE&&(bc_state(raw)==BS_OFF||bc_state(raw)==BS_RESTORED)&&audit==0)return MS_START;
 if(bc_state(raw)==BS_RECOVERY_REQUIRED||launch==LH_UNCERTAIN||elapsed>=25000000ull)return MS_FAIL;
 if(!stopping&&elapsed>=5000000ull&&launch==LH_CHILD)return MS_STOP;
 return MS_WAIT;
}
#endif
