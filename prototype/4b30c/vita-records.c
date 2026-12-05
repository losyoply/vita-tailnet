#include "contract.h"
#include <psp2kern/io/fcntl.h>
#include <errno.h>
extern int pv_prepare(const PV *,uint8_t[PUB_SIZE]);
extern void cfg_close(void);
#define ROOT "ux0:data/vita-tailnet-"
/* Kernel worker only. Exact paths, exclusive public-key creation, never
 * overwrite stale run records. Read one extra byte to reject appended data. */
static int exact(const char *path,uint8_t *p,size_t n){SceUID f=ksceIoOpen(path,SCE_O_RDONLY,0);if(f<0)return 0;int r=ksceIoRead(f,p,n+1),c=ksceIoClose(f);return c==0&&r==(int)n;}
int pv_vita_prepare(PV *p){uint8_t b[PV_SIZE+1],out[PUB_SIZE];if(!p)return EINVAL;memset(p,0,sizeof *p);if(!exact(ROOT "provision-41.bin",b,PV_SIZE)||!pv_decode(b,PV_SIZE,p))return EINVAL;int rc=pv_prepare(p,out);if(rc)return rc;
 SceUID f=ksceIoOpen(ROOT "public-41.bin",SCE_O_WRONLY|SCE_O_CREAT|SCE_O_EXCL,0666);if(f<0){cfg_close();return EIO;}int w=ksceIoWrite(f,out,sizeof out),c=ksceIoClose(f);if(w!=(int)sizeof out||c){cfg_close();return EIO;}return 0;}
int pv_vita_gate(const PV *p,unsigned phase){static const char *names[]={NULL,ROOT "prepare-41.bin",ROOT "config-41.bin",ROOT "link-41.bin",ROOT "run-41.bin",ROOT "stop-41.bin",ROOT "clean-41.bin"};uint8_t b[GATE_SIZE+1];return phase>=G_PREPARE&&phase<=G_CLEAN&&exact(names[phase],b,GATE_SIZE)&&pv_gate(b,GATE_SIZE,p,phase);}
int pv_vita_peer_done(const PV *p,unsigned i){static const char *d[]={ROOT "peer-a-done-41.bin",ROOT "peer-b-done-41.bin"},*c[]={ROOT "peer-a-close-41.bin",ROOT "peer-b-close-41.bin"};uint8_t b[DONE_SIZE+1];return i<2&&exact(d[i],b,DONE_SIZE)&&pv_done(b,DONE_SIZE,p,i)&&exact(c[i],b,PUB_SIZE)&&pv_closed(b,PUB_SIZE,p,i);}
