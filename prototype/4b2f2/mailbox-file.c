/* Same bounded mailbox code compiled for POSIX, Vita user and kernel.
 * Diagnostic transport only: no private keys, plaintext IP, or kernel pointers.
 * Single writer, exclusive fresh run directory; not a security boundary against
 * a malicious local process. WireGuard itself authenticates the wire data. */
#include "mailbox.h"
#if defined(MB_VITA_KERNEL)
#include <psp2kern/io/fcntl.h>
#include <psp2kern/io/stat.h>
#define MB_FOPEN ksceIoOpen
#define MB_FREAD ksceIoRead
#define MB_FWRITE ksceIoWrite
#define MB_FCLOSE ksceIoClose
#define MB_FRENAME ksceIoRename
#define MB_FSTAT ksceIoGetstat
#elif defined(MB_VITA_USER)
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#define MB_FOPEN sceIoOpen
#define MB_FREAD sceIoRead
#define MB_FWRITE sceIoWrite
#define MB_FCLOSE sceIoClose
#define MB_FRENAME sceIoRename
#define MB_FSTAT sceIoGetstat
#else
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#define MB_FOPEN open
#define MB_FREAD read
#define MB_FWRITE write
#define MB_FCLOSE close
#define MB_FRENAME rename
#endif
#if defined(MB_VITA_KERNEL)||defined(MB_VITA_USER)
#define RD SCE_O_RDONLY
#define NEW (SCE_O_CREAT|SCE_O_EXCL|SCE_O_WRONLY)
static int absent(int r){return (uint32_t)r==0x80010002u;}
static int file_size(const char *p,size_t *n){
 SceIoStat s;int r=MB_FSTAT(p,&s);if(r<0)return absent(r)?MB_PENDING:MB_IO;
 if(!SCE_S_ISREG(s.st_mode)||s.st_size<0||(uint64_t)s.st_size>MB_CAP)return MB_INVALID;
 *n=(size_t)s.st_size;return MB_OK;
}
#else
#define RD (O_RDONLY|O_NOFOLLOW)
#define NEW (O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW)
static int absent(int r){return r<0&&errno==ENOENT;}
static int file_size(const char *p,size_t *n){
 struct stat s;int r=lstat(p,&s);if(r<0)return absent(r)?MB_PENDING:MB_IO;
 if(!S_ISREG(s.st_mode)||s.st_size<0||(uint64_t)s.st_size>MB_CAP)return MB_INVALID;
 *n=(size_t)s.st_size;return MB_OK;
}
#endif
static void wipe(uint8_t *p,size_t n){volatile uint8_t *v=p;while(n--)*v++=0;}
int mb_publish(Mailbox *m,const char *root,const uint8_t *p,size_t n){
 uint8_t b[MB_CAP];char tmp[MB_PATH],final[MB_PATH];size_t old=0;
 size_t len=mb_encode(m,p,n,b,sizeof b);int rc=MB_INVALID;
 if(!len||!mb_path(root,m->next,0,final)||!mb_path(root,m->next,1,tmp))goto done;
 rc=file_size(final,&old);if(rc!=MB_PENDING){rc=rc==MB_OK?MB_EXISTS:rc;goto done;}
 int fd=MB_FOPEN(tmp,NEW,0666);if(fd<0){rc=MB_IO;goto done;}
 int wrote=(int)MB_FWRITE(fd,b,len),closed=MB_FCLOSE(fd);
 if(wrote!=(int)len||closed!=0){rc=MB_IO;goto done;}
 /* Never rename over a pre-existing final file under the single-writer contract. */
 rc=file_size(final,&old);if(rc!=MB_PENDING){rc=rc==MB_OK?MB_EXISTS:rc;goto done;}
 if(MB_FRENAME(tmp,final)!=0){rc=MB_IO;goto done;}
 rc=MB_OK;
done:wipe(b,sizeof b);return m?mb_commit(m,rc):rc;
}
int mb_receive(Mailbox *m,const char *root,uint8_t *p,size_t cap,size_t *n){
 uint8_t b[MB_CAP+1];char final[MB_PATH];size_t len=0;int rc=MB_INVALID;
 if(n)*n=0;
 if(!m||!n||!p||m->fault||m->next>=MB_STEPS||mb_writer(m->next)==m->role||!mb_path(root,m->next,0,final))goto done;
 rc=file_size(final,&len);if(rc!=MB_OK)goto done;
 if(len<MB_HEADER){rc=MB_INVALID;goto done;}
 int fd=MB_FOPEN(final,RD,0);if(fd<0){rc=MB_IO;goto done;}
 int got=(int)MB_FREAD(fd,b,sizeof b),closed=MB_FCLOSE(fd);
 if(got!=(int)len||closed!=0){rc=MB_IO;goto done;}
 rc=mb_decode(m,b,len,p,cap,n);
done:wipe(b,sizeof b);return m?mb_commit(m,rc):rc;
}
