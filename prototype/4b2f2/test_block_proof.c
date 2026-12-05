#include <assert.h>
#include <stdio.h>
#include "payload-check.h"
int main(void){BlockProof a={42,0x1000,4096,VERIFIED_RW_TYPE},b=a;assert(proof_rw(&a,0x1000,1434));assert(proof_same(&a,&b));b.type=0x1020D004;assert(!proof_rw(&b,0x1000,1434)&&!proof_same(&a,&b));b=a;b.uid=-1;assert(!proof_rw(&b,0x1000,1434)&&!proof_same(&a,&b));b=a;b.base+=4;assert(!proof_same(&a,&b));b=a;b.size--;assert(!proof_same(&a,&b));assert(!proof_rw(&a,0x1ffc,8));assert(!proof_rw(&a,0x1001,4));assert(!proof_rw(&a,0x1000,0));uint8_t x[64];fill_pattern(x,64,1);assert(!cleared_pattern(x,64));clear_pattern(x,64);assert(cleared_pattern(x,64));puts("block type, retained identity, bounds and clearing gates passed");}
