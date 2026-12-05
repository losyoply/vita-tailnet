#ifndef VT_LOGIN_FILES_H
#define VT_LOGIN_FILES_H
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include "login-protocol.h"
#include "data-layout.h"
#define VL_COMMAND_PATH VT_FILE("vita-tailnet-login-v2.command")
#define VL_INITIAL_PATH VT_FILE("vita-tailnet-login-v2.initial")
#define VL_STATUS_PATH VT_FILE("vita-tailnet-login-v2.status")
/* A single writer per record, bounded exact read with CRC checked by caller.
 * A reader observing an in-progress write retries next poll. No secret logging.
 * Vita filesystem permissions are best effort, not an app sandbox guarantee. */
static inline int vl_read_file(const char *p,void *b,size_t n){int f=sceIoOpen(p,SCE_O_RDONLY,0);if(f<0)return 0;size_t at=0;while(at<n){int r=sceIoRead(f,(char*)b+at,n-at);if(r<=0||r>(int)(n-at))break;at+=r;}unsigned char extra;int tail=sceIoRead(f,&extra,1),close=sceIoClose(f);return at==n&&tail==0&&close==0;}
static inline int vl_write_file_rc(const char *p,const void *b,size_t n,int mode){int f=sceIoOpen(p,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_TRUNC,mode);if(f<0)return f;size_t at=0;int r=0;while(at<n){r=sceIoWrite(f,(const char*)b+at,n-at);if(r<=0||r>(int)(n-at))break;at+=r;}int sync=sceIoSyncByFd(f,0),close=sceIoClose(f);return at!=n?(r<0?r:-1):sync<0?sync:close<0?close:0;}
static inline int vl_write_file(const char *p,const void *b,size_t n){return vl_write_file_rc(p,b,n,0600)==0;}
/* Initial/action records contain only session metadata, never auth material.
 * Use the same creation mode as the hardware-proven control request files. */
static inline int vl_write_command_rc(VLoginCommand *c){VLoginCommand check;const char *path=c->seq==1?VL_INITIAL_PATH:VL_COMMAND_PATH;vl_command_seal(c);int rc=vl_write_file_rc(path,c,sizeof *c,0666);if(rc<0)return rc;return vl_read_file(path,&check,sizeof check)&&!memcmp(c,&check,sizeof check)?0:-2;}
static inline int vl_write_command(VLoginCommand *c){return vl_write_command_rc(c)==0;}
static inline int vl_write_status(VLoginStatus *s){vl_seal(s);return vl_write_file(VL_STATUS_PATH,s,sizeof *s);}
#endif
