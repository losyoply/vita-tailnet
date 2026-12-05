#include "os_audit.h"
#include <psp2/net/net.h>
#include <psp2/net/net_syscalls.h>
#include <stdio.h>
typedef struct {char name[16];uint8_t bytes[16];} Req;
_Static_assert(sizeof(Req)==32,"flags ABI");
static Buffer a,b;
static int list(void *v,Buffer *p){(void)v;return sceNetSyscallGetIfList(p->data,COUNT);}
static int flags(void *v,const char *name,uint32_t *out){Req r={0};memcpy(r.name,name,strlen(name));int rc=sceNetSyscallIoctl(*(int *)v,0xc0206911u,&r);if(!rc)*out=(unsigned)r.bytes[0]|((unsigned)r.bytes[1]<<8);return rc;}
static int addr(void *v,const char *name){Req r={0};memcpy(r.name,name,strlen(name));return sceNetSyscallIoctl(*(int *)v,0xc0206921u,&r);}
/* No init/term, attach, flag setting, alias write, route write or plugin
 * load. Uses only the raw syscalls already used by the successful launcher. */
int vt_os_audit(char *out,size_t cap){OAudit o={0};int fd=sceNetSyscallSocket("vt_os_audit",SCE_NET_AF_INET,SCE_NET_SOCK_DGRAM,0);if(fd<0){o.status=OA_SOCKET;o.socket_rc=fd;}else{OAOps op={&fd,list,flags,addr};oa_query(&op,&a,&b,&o);o.close_rc=sceNetSyscallClose(fd);if(o.close_rc)o.status=OA_CLOSE;}
 int n=snprintf(out,cap,"OS_AUDIT_V1\nstatus=%u\nindex=%u\nflags=0x%04x\ncount=%u\nmac_shape=%u\nlist_a=%d\nlist_b=%d\nflag_rc=%d\naddr_rc=%d\nsocket_rc=%d\nclose_rc=%d\n",o.status,o.index,o.flags,o.count,o.mac_shape,o.list_a,o.list_b,o.flag_rc,o.addr_rc,o.socket_rc,o.close_rc);return n>0&&(size_t)n<cap?n:-1;}
