#include "cold-start-policy.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 assert(cold_plan(1,0,1,1,0)==COLD_NOTHING);
 assert(cold_plan(1,0,2,1,0)==COLD_NOTHING);
 assert(cold_plan(1,17,1,1,1)==COLD_ARCHIVE);
 assert(cold_plan(1,1,2,1,1)==COLD_REFUSE);
 assert(cold_plan(1,1,1,1,0)==COLD_REFUSE);
 assert(cold_plan(0,0,1,1,1)==COLD_REFUSE);
 assert(cold_plan(1,1,1,0,1)==COLD_REFUSE);
 puts("COLD_START_POLICY_PASS 7 cases");
}
