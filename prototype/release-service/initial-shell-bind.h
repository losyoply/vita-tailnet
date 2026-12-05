#ifndef VT_INITIAL_SHELL_BIND_H
#define VT_INITIAL_SHELL_BIND_H
#include "managed90-lifecycle.h"
/* Only the first heartbeat from the already title/main-thread checked
 * native owner may bind its shell generation. A newly loaded native
 * module starts at native epoch zero even if the shell has woken before. */
enum { SHELL_FIXED=0, SHELL_AFTER_WAKE=1, SHELL_FIRST=2 };
static inline int initial_shell_match(unsigned mode,int previous,int proposed){
 if(mode==SHELL_FIRST)return previous==0&&(proposed==0||(proposed>0&&(proposed&3)==2));
 if(mode==SHELL_AFTER_WAKE)return m90_shell_bind(previous,proposed);
 return mode==SHELL_FIXED&&previous>=0&&proposed==previous;
}
#endif
