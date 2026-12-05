#ifndef VT_BACKGROUND_OWNER_TITLE_H
#define VT_BACKGROUND_OWNER_TITLE_H
#include <string.h>
/* Isolated experimental core: exactly the background child's SFO title,
 * not a union of foreground/child titles. The live kernel title must be
 * measured before deployment. This is not a standalone authorization:
 * callers still require the main thread, process pin, epoch and lease. */
#define VT_BACKGROUND_OWNER_TITLE "VTBG00004"
static inline int vt_owner_title(const char *s){
    return s && !memcmp(s,VT_BACKGROUND_OWNER_TITLE,sizeof VT_BACKGROUND_OWNER_TITLE);
}
#endif
