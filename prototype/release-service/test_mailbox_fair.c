#include "mailbox-fair.h"
#include <assert.h>
#include <stdio.h>
int main(void){for(unsigned i=0;i<100000;i++){MailboxFair m={0};assert(!mf_skip(&m));mf_collision(&m);assert(mf_skip(&m));mf_acquired(&m);assert(!mf_skip(&m));mf_collision(&m);for(unsigned j=0;j<5;j++)assert(mf_skip(&m));assert(!mf_skip(&m));mf_acquired(&m);assert(!mf_skip(&m));}puts("MAILBOX_FAIR_PASS 100000 bounded handoff cycles");}
