#include "install.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
typedef struct {const char *path;unsigned char data[1024];size_t size;int present;} File;
typedef struct {File f[6];unsigned op,fail,commits;int deny_rename;} FS;
static File *file(FS *s,const char *path){for(unsigned i=0;i<6;i++)if(!strcmp(s->f[i].path,path))return &s->f[i];abort();}
static int rd(void *v,const char *p,void *b,size_t cap,size_t *n){FS *s=v;File *f=file(s,p);if(++s->op==s->fail)return -9;if(!f->present)return 1;if(f->size>cap)return -8;*n=f->size;memcpy(b,f->data,*n);return 0;}
static int cr(void *v,const char *p,const void *b,size_t n){FS *s=v;File *f=file(s,p);assert(strcmp(p,VT_CONFIG)&&strcmp(p,VT_ALT));if(++s->op==s->fail||f->present||n>sizeof f->data)return -9;memcpy(f->data,b,n);f->size=n;f->present=1;return 0;}
static int re(void *v,const char *a,const char *b){FS *s=v;assert((!strcmp(a,VT_CONFIG)&&(!strcmp(b,VT_OLD)||!strcmp(b,VT_TEMP)))||(!strcmp(b,VT_CONFIG)&&(!strcmp(a,VT_TEMP)||!strcmp(a,VT_OLD))));if(++s->op==s->fail||s->deny_rename)return -9;File *x=file(s,a),*y=file(s,b);assert(x->present&&!y->present&&file(s,VT_BACKUP)->present&&file(s,VT_TARGET)->present);memcpy(y->data,x->data,x->size);y->size=x->size;y->present=1;x->present=0;if(!strcmp(a,VT_TEMP))s->commits++;return 0;}
static FS setup(const char *c){FS s={.f={{.path=VT_CONFIG},{.path=VT_ALT},{.path=VT_TARGET},{.path=VT_BACKUP},{.path=VT_TEMP},{.path=VT_OLD}}};s.f[0].size=strlen(c);s.f[0].present=1;memcpy(s.f[0].data,c,s.f[0].size);return s;}
static void exact(File *f,const void *b,size_t n){assert(f->present&&f->size==n&&!memcmp(f->data,b,n));}
static void plan(const char *before,const char *after,int rc){char b[1024];size_t n=0;assert(vi_plan(before,strlen(before),b,sizeof b,&n)==rc);if(rc>=0)assert(n==strlen(after)&&!memcmp(b,after,n));}
int main(int argc,char **argv){
 if(argc==3){static char in[VT_CAP],out[VT_CAP],expected[VT_CAP];FILE *f=fopen(argv[1],"rb");assert(f);size_t n=fread(in,1,sizeof in,f);assert(!ferror(f)&&feof(f));fclose(f);f=fopen(argv[2],"rb");assert(f);size_t m=fread(expected,1,sizeof expected,f);assert(!ferror(f)&&feof(f));fclose(f);size_t z=0;assert(vi_plan(in,n,out,sizeof out,&z)==1&&z==m&&!memcmp(out,expected,m));puts("FIXTURE_PASS exact expected config bytes; no config printed");return 0;}
 assert(argc==1);
 const char *before="# preserve\n*KERNEL\nur0:tai/storage.skprx\nur0:tai/vt-tailnet-native-v1s.skprx\n*main\nur0:tai/other.suprx\n";
 const char *after="# preserve\n*KERNEL\nur0:tai/storage.skprx\n" VT_TARGET "\n*main\nur0:tai/other.suprx\n";
 plan(before,after,1);plan(after,after,0);plan("*KERNEL\n*main\n", "*KERNEL\n" VT_TARGET "\n*main\n",1);plan("*KERNEL\r\n# test\r\n*main\r\n","*KERNEL\r\n# test\r\n" VT_TARGET "\r\n*main\r\n",1);plan("*KERNEL","*KERNEL\n" VT_TARGET "\n",1);plan("*KERNEL\n" VT_TARGET,"*KERNEL\n" VT_TARGET,0);
 plan("*KERNEL\n*KERNEL\n","",-3);plan("*KERNEL\n*main\n" VT_TARGET "\n","",-4);plan("*KERNEL\n" VT_TARGET "\n" VT_TARGET "\n","",-4);plan("*KERNEL\n ur0:tai/vt-tailnet-native-v1s.skprx\n","",-5);plan("*KERNEL\n ur0:tai/vt-tailnet-native-unknown.skprx\n","",-5);plan("*main\n","",-6);plan("*KERNEL\r\n*main\n","",-2);
 const uint8_t payload[]={1,3,7,9};char scratch[1024];size_t n=strlen(before),m=strlen(after);
 for(unsigned fault=0;fault<45;fault++){
  FS s=setup(before);s.fail=fault;VInstallIO io={&s,rd,cr,re};int rc=vi_install(&io,before,n,after,m,payload,sizeof payload,scratch,sizeof scratch);
  if(rc==VI_OK){exact(file(&s,VT_CONFIG),after,m);exact(file(&s,VT_BACKUP),before,n);exact(file(&s,VT_OLD),before,n);exact(file(&s,VT_TARGET),payload,sizeof payload);}else if(rc==VI_RECOVERY){exact(file(&s,VT_BACKUP),before,n);if(file(&s,VT_OLD)->present)exact(file(&s,VT_OLD),before,n);}else{exact(file(&s,VT_CONFIG),before,n);assert(rc<0);}
 }
 for(unsigned fault=0;fault<6;fault++){
  FS s=setup(before);VInstallIO io={&s,rd,cr,re};File *f=NULL;
  if(fault==0)f=file(&s,VT_ALT);if(fault==1)f=file(&s,VT_TARGET);if(fault==2)f=file(&s,VT_BACKUP);if(fault==3)f=file(&s,VT_TEMP);if(fault==5)f=file(&s,VT_OLD);if(f)f->present=1,f->size=1,f->data[0]=99;if(fault==4)s.deny_rename=1;
  assert(vi_install(&io,before,n,after,m,payload,sizeof payload,scratch,sizeof scratch)<0&&!s.commits);exact(file(&s,VT_CONFIG),before,n);if(f)exact(f,"c",1);
 }
 FS s=setup(before);VInstallIO io={&s,rd,cr,re};assert(vi_install(&io,before,n,after,m,payload,sizeof payload,scratch,sizeof scratch)==VI_OK);assert(vi_install(&io,after,m,after,m,payload,sizeof payload,scratch,sizeof scratch)==VI_ALREADY&&s.commits==1);
 puts("INSTALL_PASS byte-preserving config, 45 IO fault cases, conflicts, two-rename rollback, idempotence");return 0;
}
