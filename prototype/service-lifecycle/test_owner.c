#include <assert.h>
#include <stdio.h>
#include "owner.h"
int main(void){
 VtOwner o={0};
 assert(vt_action(&o,0,0)==VT_START&&vt_claim(&o,10,20,1)&&o.generation==1); /* cold */
 assert(vt_action(&o,1,0)==VT_ATTACH&&!vt_claim(&o,11,21,1)); /* healthy */
 assert(vt_action(&o,0,0)==VT_RESTART&&vt_action(&o,0,1)==VT_BUSY); /* stale */
 assert(!vt_fence(&o,2)&&vt_fence(&o,1)&&!vt_admit(&o,10,20,1)); /* fence */
 assert(!vt_release(&o,1,0,1,1)&&!vt_claim(&o,11,21,1)); /* live owner */
 assert(!vt_release(&o,1,1,0,1)); /* in-flight data */
 assert(!vt_release(&o,1,1,1,0)); /* route ownership */
 assert(vt_release(&o,1,1,1,1)&&vt_claim(&o,10,20,1)&&o.generation==2); /* PID reuse */
 assert(!vt_admit(&o,10,20,1)&&vt_admit(&o,10,20,2)&&!vt_fence(&o,1)); /* stale request */
 assert(vt_fence(&o,2)&&vt_release(&o,2,1,1,1)&&!vt_claim(&o,11,21,0)); /* clean only */
 puts("SIMPLE_OWNER_PASS 10 targeted cases");return 0;
}
