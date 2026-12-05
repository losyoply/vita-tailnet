#include <assert.h>
#include "cli-dirty.h"
int main(void){
 CliVisual a={1,2,3,0,0},b=a;
 assert(cli_dirty(a,b)==0);
 b.focus=3;assert(cli_dirty(a,b)==((1u<<2)|(1u<<3)));
 b=a;b.message=19;assert(cli_dirty(a,b)==CLI_MESSAGE);
 b=a;b.verified=1;assert(cli_dirty(a,b)==CLI_SERVICE);
 b=a;b.prereq=0;assert(cli_dirty(a,b)==(CLI_CORE|CLI_ID));
 b=a;b.focus=0;b.message=13;b.verified=1;assert(cli_dirty(a,b)==((1u<<0)|(1u<<2)|CLI_MESSAGE|CLI_SERVICE));
 a.valid=0;assert(cli_dirty(a,b)==CLI_ALL);
 return 0;
}
