#include <assert.h>
#include "manual-start-policy.h"
int main(void){
 uint32_t off=bc_status(BS_OFF,0,0,0),online=bc_status(BS_CONNECTED,2,0,1),restored=bc_status(BS_RESTORED,0,0,1),bad=bc_status(BS_RECOVERY_REQUIRED,0,0,1);
 assert(ms_decide(0,1,LH_CHILD,online,0,9000000)==MS_ATTACH);
 assert(ms_decide(0,0,LH_CHILD,online,0,4999999)==MS_WAIT);
 assert(ms_decide(0,0,LH_CHILD,online,0,5000000)==MS_STOP);
 assert(ms_decide(1,1,LH_CHILD,online,0,6000000)==MS_WAIT);
 assert(ms_decide(1,0,LH_IDLE,restored,0,6000000)==MS_START);
 assert(ms_decide(0,0,LH_IDLE,off,0,0)==MS_START);
 assert(ms_decide(1,0,LH_IDLE,restored,1,25000000)==MS_FAIL);
 assert(ms_decide(1,0,LH_CHILD,online,0,25000000)==MS_FAIL);
 assert(ms_decide(0,0,LH_CHILD,bad,0,5000000)==MS_FAIL);
 assert(ms_decide(0,0,LH_UNCERTAIN,off,0,0)==MS_FAIL);
 return 0;
}
