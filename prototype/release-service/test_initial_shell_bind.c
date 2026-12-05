#include "initial-shell-bind.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 assert(initial_shell_match(SHELL_FIRST,0,0));
 assert(initial_shell_match(SHELL_FIRST,0,6));
 assert(!initial_shell_match(SHELL_FIRST,0,5)&&!initial_shell_match(SHELL_FIRST,0,-1));
 assert(!initial_shell_match(SHELL_FIRST,6,10));
 assert(initial_shell_match(SHELL_FIXED,6,6)&&!initial_shell_match(SHELL_FIXED,6,10));
 assert(initial_shell_match(SHELL_AFTER_WAKE,6,10)&&!initial_shell_match(SHELL_AFTER_WAKE,6,6));
 puts("INITIAL_SHELL_BIND_PASS 6 cases");
}
