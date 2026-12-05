#include "vita-scope.h"
/* One worker only, no user-supplied snapshot or address. A failed capture
 * is terminal at caller; keep the original baseline until teardown. */
static VKS k;
int vk_preflight(uint64_t owner){if(!k.scope.captured)return vks_capture(&k,owner);if(k.scope.proof.owner!=owner)return ESTALE;return vks_preflight(&k);}
int vk_live(uint64_t owner,unsigned *idx){return vks_live(&k,owner,idx);}
int vk_restored(void){return vks_restored(&k);}
