#include <assert.h>
#include <stdio.h>
#include "resume_commit.h"
int main(void){for(unsigned i=0;i<100000;i++){
 uint32_t s=RC_IDLE,w=4*i+6;
 assert(rc_move(&s,RC_IDLE,RC_READY));assert(!rc_move(&s,RC_READY,RC_COMMITTED));
 assert(rc_move(&s,RC_READY,RC_CLAIMED));assert(!rc_move(&s,RC_READY,RC_CLAIMED));
 assert(rc_live(w,w,1,1,0));assert(!rc_live(w,w+4,1,1,0));assert(!rc_live(w,w,0,1,0));assert(!rc_live(w,w,1,0,0));assert(!rc_live(w,w,1,1,1));
 assert(rc_move(&s,RC_CLAIMED,RC_ACK));assert(rc_move(&s,RC_ACK,RC_COMMITTED));
 s=RC_CLAIMED;assert(rc_move(&s,RC_CLAIMED,RC_FAILED));assert(!rc_move(&s,RC_CLAIMED,RC_ACK));
 }puts("RESUME_COMMIT_PASS 100000 transitions");}
