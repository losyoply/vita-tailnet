#include "vita-scope.h"
#include <psp2kern/netps.h>
#include <psp2kern/kernel/threadmgr.h>
/* SDK exported kernel network functions only. No undocumented function
 * offsets. Raw AF_ROUTE support in these exports needs hardware proof. */
static int query(VKS *c,uint32_t ip,int masked,const char *name,Detail *out){if(!c||!out||!name||c->seq==UINT32_MAX)return 0;memset(out,0,sizeof *out);uint32_t seq=++c->seq;int fd=ksceNetSocket("vt41_kroute",17,SCE_NET_SOCK_RAW,0);c->open_rc=fd;if(fd<0)return 0;uint8_t q[RH+32] __attribute__((aligned(4))),b[RCAP] __attribute__((aligned(4)));unsigned n=request(q,!masked,seq);w32(q+RH+4,ip);if(masked)w32(q+RH+20,ip?MR_MASK:0);int rc=ksceNetSend(fd,q,n,SCE_NET_MSG_DONTWAIT),ok=0;c->send_rc=rc;
 if(rc==(int)n)for(unsigned j=0;j<40;j++){memset(b,0,sizeof b);rc=ksceNetRecv(fd,b,sizeof b,SCE_NET_MSG_DONTWAIT);c->recv_rc=rc;if(rc==0||rc==-35||(uint32_t)rc==(uint32_t)SCE_NET_ERROR_EWOULDBLOCK){ksceKernelDelayThread(1000);continue;}if(rc<0||rc>(int)sizeof b)break;int z=detail_parse(b,(size_t)rc,seq,name,out);if(!z)continue;ok=z==1;break;}
 c->close_rc=ksceNetClose(fd);return ok&&c->close_rc==0;}
static int rd(void *v,uint32_t ip,int masked,const char *name,Detail *out){if((ip&&(ip<MR_NET||ip>MR_NET+7))||(masked&&ip&&ip!=MR_NET))return 0;return query(v,ip,masked,name,out);}
static int lp(void *v,Detail *out){return query(v,0x7f000001u,0,"lo0",out);}
int vks_capture(VKS *c,uint64_t owner){return c?ks_capture(&c->scope,owner,rd,lp,c):EINVAL;}
int vks_preflight(VKS *c){return c?ks_preflight(&c->scope,rd,lp,c):EINVAL;}
int vks_live(VKS *c,uint64_t owner,unsigned *index){return c?ks_live(&c->scope,owner,rd,lp,c,index):EINVAL;}
int vks_restored(VKS *c){return c?ks_restored(&c->scope,rd,lp,c):EINVAL;}
