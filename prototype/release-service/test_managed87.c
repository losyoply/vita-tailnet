#include "managed87-retry.h"
#include <assert.h>
#include <stdio.h>
int main(void){for(unsigned n=0;n<100000;n++)for(unsigned b=0;b<64;b++){unsigned r=m87_decide(b&1,b&2,b&4,b&8,b&16,b&32);assert(r==((b&62)!=62?M87_BLOCK:(b&1)?M87_RETRY:M87_IDLE));}puts("MANAGED87_RETRY_PASS 6400000 proof combinations");}
