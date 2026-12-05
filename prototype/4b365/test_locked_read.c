#include "locked_read.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 LRProof a={1,0x1000,4096,0x1020d006},b=a;
 assert(!lr_compare(&a,&b));
 b.uid++;assert(lr_compare(&a,&b)==LR_UID);b=a;
 b.base+=4;assert(lr_compare(&a,&b)==LR_BASE);b=a;
 b.size+=4;assert(lr_compare(&a,&b)==LR_SIZE);b=a;
 b.type++;assert(lr_compare(&a,&b)==LR_TYPE);
 assert(!lr_translate(0,0x1004,0x1004));
 assert(lr_translate(1,0x1004,0x1004)==LR_TRANSLATE);
 assert(lr_translate(-1,0x1004,0x1004)==LR_TRANSLATE);
 assert(lr_translate(0,0x1004,0x1008)==LR_PHYSICAL);
 puts("LOCKED_READ_PASS: exact proof fields, translation result, physical address equality");
}
