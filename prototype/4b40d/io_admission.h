#ifndef VT_IO_ADMISSION_H
#define VT_IO_ADMISSION_H
#include <errno.h>
enum { IO_DENY, IO_WAIT, IO_ALLOW };
/* A prior session cannot send over a new wake generation. Resource
 * close and read-only underlay observations are allowed after readiness. */
static inline int io_admit(int gate,int session,int cleanup){
 if(gate==-EAGAIN)return IO_WAIT;
 if(gate<0)return IO_DENY;
 return cleanup||(session>=0&&gate==session)?IO_ALLOW:IO_DENY;
}
#endif
