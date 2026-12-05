#include "vita-life.h"
/* Single trusted worker; one static scratch event, wiped on every exit. */
int vn_take_ip(uint32_t ip,uint8_t *p,size_t cap,size_t *n){static GEvent e;if(!p||!n)return EINVAL;*n=0;explicit_bzero(&e,sizeof e);int rc=vl_native(ip,&e);if(!rc){if(vl_stopped()||e.event.kind!=MC_IP||e.event.ip!=ip||!e.event.len||e.event.len>cap)rc=EIO;else{memcpy(p,e.event.bytes,e.event.len);*n=e.event.len;}}explicit_bzero(&e,sizeof e);return rc;}
