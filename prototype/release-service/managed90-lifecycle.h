#ifndef VT_MANAGED90_LIFECYCLE_H
#define VT_MANAGED90_LIFECYCLE_H
#include <stdint.h>
/* Explicit recovery classification. Neither a transport error nor a timeout
 * is evidence that ownership has transferred. */
enum { M90_HOLD, M90_SAME, M90_WAKE, M90_BLOCK };
static inline unsigned m90_action(int same,int wake,int retired,int routes,int changed,int unsafe){
 if(unsafe||(changed&&!routes))return M90_BLOCK;
 if(!retired)return M90_HOLD;
 if(wake)return M90_WAKE;
 return same?M90_SAME:M90_HOLD;
}
static inline int m90_next_serial(uint32_t old,uint32_t next){return old&&old!=UINT32_MAX&&next==old+1;}
static inline int m90_shell_bind(int previous,int proposed){return previous>=0&&proposed>previous&&(proposed&3)==2;}
#endif
