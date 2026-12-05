/* In-process installer. Reuse the validated transaction, no LoadExec,
 * no kernel reload, no arbitrary paths. Called only after UI confirmation. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include "../4b413/installer/install.h"
#ifdef VT_SIMPLE_OWNER
#include "simple-owner-payload.h"
#elif defined(VT_MANUAL_RETIRE_PAYLOAD)
#include "manual-retire-payload.h"
#else
#include "../4b413/build/payload_meta.h"
#endif
#include "data-layout.h"
/* Bound config size conservatively; larger configs are refused, never truncated.
 * Allocate the workspace on demand, not in the parent's startup BSS. */
enum { SETUP_CONFIG_CAP=8192 };
typedef struct {char original[SETUP_CONFIG_CAP],next[SETUP_CONFIG_CAP];uint8_t scratch[SETUP_CONFIG_CAP];} SetupWork;
static void log_rc(const char *stage,int rc){char b[96];int n=snprintf(b,sizeof b,"%s=%d (0x%08X)\n",stage,rc,(unsigned)rc);int f=sceIoOpen(VT_UI_LOG,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_APPEND,0666);if(f>=0){if(n>0&&n<(int)sizeof b)sceIoWrite(f,b,n);sceIoClose(f);}}
static int rd(void *ctx,const char *path,void *buf,size_t cap,size_t *n){(void)ctx;SceIoStat st={0};int r=sceIoGetstat(path,&st);*n=0;if((uint32_t)r==0x80010002u)return 1;if(!r&&!strcmp(path,VT_ALT)&&SCE_S_ISDIR(st.st_mode))return 1;if(r<0||!SCE_S_ISREG(st.st_mode)||st.st_size<0||(uint64_t)st.st_size>cap)return -1;int f=sceIoOpen(path,SCE_O_RDONLY,0);if(f<0)return -2;size_t want=(size_t)st.st_size;while(*n<want){r=sceIoRead(f,(char*)buf+*n,want-*n);if(r<=0||r>(int)(want-*n))break;*n+=r;}uint8_t extra;int e=sceIoRead(f,&extra,1),c=sceIoClose(f);return *n==want&&e==0&&c==0?0:-3;}
static int create(void *ctx,const char *path,const void *buf,size_t n){(void)ctx;SceIoStat st={0};int r=sceIoGetstat(path,&st);if((uint32_t)r!=0x80010002u)return -1;int f=sceIoOpen(path,SCE_O_WRONLY|SCE_O_CREAT,0666);if(f<0)return f;size_t at=0;while(at<n){r=sceIoWrite(f,(const char*)buf+at,n-at);if(r<=0||r>(int)(n-at))break;at+=r;}int s=sceIoSyncByFd(f,0),c=sceIoClose(f);return s<0?s:c<0?c:at==n?0:-1;}
static int move(void *ctx,const char *a,const char *b){(void)ctx;SceIoStat st={0};if((uint32_t)sceIoGetstat(b,&st)!=0x80010002u)return -1;return sceIoRename(a,b);}
static uint32_t crc_step(uint32_t c,const uint8_t *p,size_t n){while(n--){c^=*p++;for(unsigned i=0;i<8;i++)c=(c>>1)^(0xedb88320u&-(c&1u));}return c;}
typedef struct {const char *src,*dst;size_t size;uint32_t crc;} Payload;
static const Payload payloads[]={
 {"app0:vt_dynamic.skprx",VT_TARGET,VT_PAYLOAD_SIZE,VT_PAYLOAD_CRC32},
 {"app0:vt_wake_reporter.suprx",VT_REPORTER,VT_REPORTER_SIZE,VT_REPORTER_CRC32}};
static int exact_read(int f,uint8_t *b,size_t n){size_t at=0;while(at<n){int r=sceIoRead(f,b+at,n-at);if(r<=0||r>(int)(n-at))return 0;at+=r;}return 1;}
static int exact_write(int f,const uint8_t *b,size_t n){size_t at=0;while(at<n){int r=sceIoWrite(f,b+at,n-at);if(r<=0||r>(int)(n-at))return 0;at+=r;}return 1;}
/* Mode 0: validate package, 1: compare installed bytes, 2: create missing file.
 * Never truncate existing files. A failed partial copy cannot be installed. */
static int stream_payload(const Payload *p,int mode){
 SceIoStat st={0};int r=sceIoGetstat(p->src,&st);if(r<0||!SCE_S_ISREG(st.st_mode)||(uint64_t)st.st_size!=p->size){log_rc("setup_source_stat",r);return 0;}
 int src=sceIoOpen(p->src,SCE_O_RDONLY,0),dst=-1,ok=0;uint8_t b[1024],d[1024];uint32_t crc=~0u;
 if(src<0){log_rc("setup_source_open",src);return 0;}
 if(mode){r=sceIoGetstat(p->dst,&st);if(mode==1){if(r<0||!SCE_S_ISREG(st.st_mode)||(uint64_t)st.st_size!=p->size)goto done;dst=sceIoOpen(p->dst,SCE_O_RDONLY,0);}else{if((uint32_t)r!=0x80010002u)goto done;dst=sceIoOpen(p->dst,SCE_O_WRONLY|SCE_O_CREAT,0666);}if(dst<0){log_rc("setup_dest_open",dst);goto done;}}
 for(size_t left=p->size;left;){size_t n=left>sizeof b?sizeof b:left;if(!exact_read(src,b,n))goto done;crc=crc_step(crc,b,n);if(mode==1&&(!exact_read(dst,d,n)||memcmp(b,d,n)))goto done;if(mode==2&&!exact_write(dst,b,n))goto done;left-=n;}
 if(sceIoRead(src,b,1)!=0||~crc!=p->crc)goto done;
 if(mode==1&&sceIoRead(dst,d,1)!=0)goto done;
 if(mode==2&&sceIoSyncByFd(dst,0)<0)goto done;
 ok=1;
 done:if(dst>=0&&sceIoClose(dst)<0)ok=0;if(sceIoClose(src)<0)ok=0;return ok;
}
static int verify_payloads(void *ctx){(void)ctx;for(unsigned i=0;i<sizeof payloads/sizeof payloads[0];i++)if(!stream_payload(&payloads[i],1))return 0;return 1;}
static int ensure_payloads(void){for(unsigned i=0;i<sizeof payloads/sizeof payloads[0];i++){const Payload *p=&payloads[i];SceIoStat st={0};int r=sceIoGetstat(p->dst,&st);if((uint32_t)r==0x80010002u){if(!stream_payload(p,2))return 0;}else if(r<0)return 0;if(!stream_payload(p,1))return 0;}return 1;}
extern int vt_os_audit(char *,size_t);
static int perform(SetupWork *w){VInstallIO io={NULL,rd,create,move};size_t n=0,m=0,z=0;
 int ar0=rd(NULL,VT_ALT,w->scratch,sizeof w->scratch,&z);log_rc("setup_alt",ar0);if(ar0!=1)return VI_ALT;
 int cr=rd(NULL,VT_CONFIG,w->original,sizeof w->original,&n);log_rc("setup_config_read",cr);if(cr)return VI_READ;
 int plan=vi_plan(w->original,n,w->next,sizeof w->next,&m);if(plan<0){log_rc("plan",plan);return VI_PLAN;}
 for(unsigned i=0;i<sizeof payloads/sizeof payloads[0];i++){int valid=stream_payload(&payloads[i],0);log_rc("setup_package_valid",valid);if(!valid)return VI_PAYLOAD;}
 if(!plan)return verify_payloads(NULL)?VI_ALREADY:VI_PAYLOAD;
 char audit[512]={0};int ar=vt_os_audit(audit,sizeof audit);int idle=ar>0&&(strstr(audit,"status=1\n")||strstr(audit,"status=2\n"));log_rc("setup_audit_idle",idle);if(!idle)return VI_RACE;
 if(!vi_match(&io,VT_CONFIG,w->original,n,w->scratch,sizeof w->scratch))return VI_RACE;
 int ensured=ensure_payloads();log_rc("setup_payloads_ready",ensured);if(!ensured)return VI_PAYLOAD;
 return vi_commit_config(&io,w->original,n,w->next,m,w->scratch,sizeof w->scratch,verify_payloads,NULL);
}
int vt_install_core(void){
 log_rc("setup_begin",sizeof(SetupWork));SetupWork *w=malloc(sizeof *w);if(!w){log_rc("setup_alloc",-20);return -20;}
 int rc=perform(w);free(w);log_rc("embedded_setup",rc);return rc;
}
