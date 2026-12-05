#include <assert.h>
#include "manual-retire-policy.h"
int main(void){
 assert(mr95_cleanup(1,1,6,6,2,2));
 assert(!mr95_cleanup(1,1,14,6,2,2));
 assert(!mr95_cleanup(1,0,6,6,2,2));
 assert(!mr95_cleanup(0,1,6,6,2,2));
 assert(mr95_parked(1,1,1,0,0,0,0,1,1));
 assert(!mr95_parked(1,1,0,0,0,0,0,1,1));
 assert(!mr95_parked(1,1,1,0,1,0,0,1,1));
 assert(mr95_lease(0,2,0,0)==MR95_RETIRE);
 assert(mr95_lease(0,5,1,0)==MR95_PARK);
 assert(mr95_lease(0,5,0,0)==MR95_BLOCK);
 return 0;
}
