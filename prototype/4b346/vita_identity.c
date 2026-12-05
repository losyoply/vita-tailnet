/* Actual local kernel key source for no_prepare. Not exported in a syscall.
 * Requires a trusted, exclusive owner established by the launcher before
 * calling. Existing diagnostic binaries do not participate in such a lock. */
#include "local_identity.h"
#include <psp2kern/io/fcntl.h>
#include <errno.h>
static void wipe(void *p,size_t n){volatile uint8_t *v=p;while(n--)*v++=0;}
int vt_local_node_key(void *ctx,uint8_t out[32]){
 (void)ctx;if(!out)return EINVAL;wipe(out,32);uint8_t b[133]={0};
 SceUID fd=ksceIoOpen("ux0:data/vt-login-identity-v1.bin",SCE_O_RDONLY,0);if(fd<0)return EIO;
 int n=ksceIoRead(fd,b,sizeof b),c=ksceIoClose(fd);int rc=!c&&n==132&&vi_node(b,(size_t)n,out)?0:EACCES;
 wipe(b,sizeof b);if(rc)wipe(out,32);return rc;
}
