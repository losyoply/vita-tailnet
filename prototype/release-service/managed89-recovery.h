#ifndef VT_MANAGED89_RECOVERY_H
#define VT_MANAGED89_RECOVERY_H
#include <stdint.h>
/* Waiting is not a cleanup failure. Only a positively retired worker and
 * stable, current observations authorize the first route mutation. */
enum { M89_WAIT, M89_READY, M89_BLOCK };
typedef struct { uint64_t first; unsigned samples; } M89Wait;
static inline unsigned m89_wait(M89Wait *w,uint64_t now,int epoch,int retired,int heartbeat,int preflight){
 if(!epoch||!retired||!heartbeat)return M89_BLOCK;
 if(!preflight){*w=(M89Wait){0};return M89_WAIT;}
 if(!w->samples||now<w->first){w->first=now;w->samples=1;return M89_WAIT;}
 if(w->samples<3)w->samples++;
 return w->samples>=3&&now-w->first>=1000000ull?M89_READY:M89_WAIT;
}
#endif
