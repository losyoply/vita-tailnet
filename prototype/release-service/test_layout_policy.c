#include "layout-policy.h"
#include <assert.h>
#include <stdio.h>
int main(void){assert(layout_pair_ok(0,0));assert(layout_pair_ok(1,0));assert(layout_pair_ok(0,1));assert(!layout_pair_ok(1,1));assert(!layout_pair_ok(-1,0));assert(layout_epoch_name("rearm.0000000E","rearm"));assert(!layout_epoch_name("rearm.0000000F","rearm"));assert(!layout_epoch_name("rearm.0000000E.bak","rearm"));assert(!layout_epoch_name("other.0000000E","rearm"));puts("LAYOUT_POLICY_PASS 9 cases");}
