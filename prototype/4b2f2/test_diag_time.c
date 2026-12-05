#include "diag-time.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 assert(!elapsed(100,100,STEP_BUDGET_MS));assert(!elapsed(100,35099,STEP_BUDGET_MS));assert(elapsed(100,35100,STEP_BUDGET_MS));
 assert(!elapsed(UINT32_MAX-10,5,20));assert(elapsed(UINT32_MAX-10,9,20));
 assert(INNER_BUDGET_MS<STEP_BUDGET_MS&&STEP_BUDGET_MS<DATA_BUDGET_MS&&DATA_BUDGET_MS<PROVISION_BUDGET_MS);
 puts("monotonic wrap and bounded deadlines pass");
}
