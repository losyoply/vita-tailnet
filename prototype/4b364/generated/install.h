#ifndef VT_INSTALL_H
#define VT_INSTALL_H
#include <stddef.h>
#include <string.h>
/* Exact owned paths only; never replace arbitrary matching substrings. */
#define VT_TARGET "ur0:tai/vt-tailnet-native-v1t.skprx"
#define VT_CONFIG "ur0:tai/config.txt"
#define VT_BACKUP "ur0:tai/vt-tailnet-v1t-config-before.bak"
#define VT_TEMP "ur0:tai/vt-tailnet-v1t-config.pending"
#define VT_OLD "ur0:tai/vt-tailnet-v1t-config.rollback"
#define VT_ALT "ux0:tai/config.txt"
#define VT_CAP 65536u
static int vi_eq(const char *s,size_t n,const char *x){return n==strlen(x)&&!memcmp(s,x,n);}
static int vi_managed(const char *s,size_t n){
 static const char *const names[]={"ur0:tai/vt-tailnet-native-v1g.skprx","ur0:tai/vt-tailnet-idle-v1j.skprx","ur0:tai/vt-tailnet-native-v1k.skprx","ur0:tai/vt-tailnet-native-v1m.skprx","ur0:tai/vt-tailnet-native-v1q.skprx","ur0:tai/vt-tailnet-native-v1s.skprx",VT_TARGET};
 for(unsigned i=0;i<sizeof names/sizeof names[0];i++)if(vi_eq(s,n,names[i]))return 1;
 return 0;
}
static int vi_contains(const char *s,size_t n,const char *x){size_t k=strlen(x);if(k>n)return 0;for(size_t i=0;i<=n-k;i++)if(!memcmp(s+i,x,k))return 1;return 0;}
/* Plan byte-preserving edit, no filesystem mutation. Require a single
 * explicit *KERNEL section and unambiguous managed entry. Preserve CRLF.
 * Insertion before the following section (or EOF), no unrelated edits. */
static int vi_plan(const char *in,size_t n,char *out,size_t cap,size_t *len){
 if(!in||!n||n>=VT_CAP||!out||!len||memchr(in,0,n))return -1;
 size_t start=0,end=0,insert=n,oldstart=0,oldend=0;unsigned kernels=0,managed=0;int kernel=0,crlf=0,first_eol=1;
 while(start<n){end=start;while(end<n&&in[end]!='\n')end++;size_t z=end-start;int has_cr=z&&in[start+z-1]=='\r';if(has_cr)z--;size_t next=end<n?end+1:end;
  if(end<n){if(first_eol){crlf=has_cr;first_eol=0;}else if(crlf!=has_cr)return -2;}
  const char *line=in+start;size_t ws=0;while(ws<z&&(line[ws]==' '||line[ws]=='\t'))ws++;if((ws&&ws<z&&line[ws]=='*')||memchr(line,'\r',z))return -5;if(z&&line[0]=='*'){if(kernel)insert=start;kernel=vi_eq(line,z,"*KERNEL");if(kernel){if(++kernels!=1)return -3;insert=n;}}
  else if(z&&line[0]!='#'){
   if(vi_managed(line,z)){if(!kernel||++managed!=1)return -4;oldstart=start;oldend=next;}
   else if(vi_contains(line,z,"vt-tailnet-")||vi_contains(line,z,"vt_dynamic"))return -5;
  }
  start=next;
 }
 if(kernels!=1)return -6;
 const char *eol=crlf?"\r\n":"\n";size_t el=strlen(eol),pl=strlen(VT_TARGET),a=managed?oldstart:insert,b=managed?oldend:insert;
 size_t lead=a&&in[a-1]!='\n'?el:0,tail=managed&&oldend==n&&in[n-1]!='\n'?0:el;
 if(n-(b-a)+lead+pl+tail>=cap)return -7;
 memcpy(out,in,a);size_t w=a;if(lead){memcpy(out+w,eol,lead);w+=lead;}memcpy(out+w,VT_TARGET,pl);w+=pl;if(tail){memcpy(out+w,eol,tail);w+=tail;}memcpy(out+w,in+b,n-b);w+=n-b;*len=w;return w==n&&!memcmp(out,in,n)?0:1;
}
/* All renames target absent paths, as in the proven Vita Translate flow.
 * Vita storage does not reliably support O_EXCL or rename-over-existing.
 * Do not truncate or remove any file. Readback an independent backup
 * before the two-rename transaction; preserve recovery files on failure. */
typedef struct {void *ctx;int (*read)(void*,const char*,void*,size_t,size_t*);int (*create)(void*,const char*,const void*,size_t);int (*move)(void*,const char*,const char*);} VInstallIO;
enum {VI_OK=0,VI_ALREADY=1,VI_READ=-10,VI_ALT=-11,VI_PLAN=-12,VI_PAYLOAD=-13,VI_BACKUP=-14,VI_TEMP=-15,VI_RACE=-16,VI_RENAME=-17,VI_VERIFY=-18,VI_RECOVERY=-19};
static int vi_match(VInstallIO *io,const char *path,const void *data,size_t n,void *scratch,size_t cap){size_t z=0;return io->read(io->ctx,path,scratch,cap,&z)==0&&z==n&&!memcmp(scratch,data,n);}
/* Create or reuse identical owned versioned file, never overwrite. */
static int vi_ensure(VInstallIO *io,const char *path,const void *data,size_t n,void *scratch,size_t cap){size_t z=0;int r=io->read(io->ctx,path,scratch,cap,&z);if(r==0)return z==n&&!memcmp(scratch,data,n);if(r!=1)return 0;return !io->create(io->ctx,path,data,n)&&vi_match(io,path,data,n,scratch,cap);}
static int vi_absent(VInstallIO *io,const char *path,void *scratch,size_t cap){size_t z=0;return io->read(io->ctx,path,scratch,cap,&z)==1;}
static int vi_restore(VInstallIO *io,const char *original,size_t n,void *scratch,size_t cap){
 if(!vi_match(io,VT_OLD,original,n,scratch,cap)||!vi_absent(io,VT_CONFIG,scratch,cap))return 0;
 if(io->move(io->ctx,VT_OLD,VT_CONFIG))return 0;
 return vi_match(io,VT_CONFIG,original,n,scratch,cap);
}
static int vi_install(VInstallIO *io,const char *original,size_t n,const char *next,size_t m,const void *payload,size_t pn,void *scratch,size_t cap){
 size_t z=0;if(!io||!original||!next||!payload||!pn||!scratch||n>cap||m>cap||pn>cap)return VI_READ;
 if(io->read(io->ctx,VT_ALT,scratch,cap,&z)!=1)return VI_ALT;
 if(!vi_match(io,VT_CONFIG,original,n,scratch,cap))return VI_RACE;
 if(n==m&&!memcmp(original,next,n))return vi_match(io,VT_TARGET,payload,pn,scratch,cap)?VI_ALREADY:VI_PAYLOAD;
 if(!vi_ensure(io,VT_TARGET,payload,pn,scratch,cap))return VI_PAYLOAD;
 if(!vi_ensure(io,VT_BACKUP,original,n,scratch,cap))return VI_BACKUP;
 if(!vi_ensure(io,VT_TEMP,next,m,scratch,cap))return VI_TEMP;
 if(io->read(io->ctx,VT_ALT,scratch,cap,&z)!=1||!vi_match(io,VT_CONFIG,original,n,scratch,cap)||!vi_match(io,VT_BACKUP,original,n,scratch,cap)||!vi_match(io,VT_TARGET,payload,pn,scratch,cap)||!vi_match(io,VT_TEMP,next,m,scratch,cap)||!vi_absent(io,VT_OLD,scratch,cap))return VI_RACE;
 if(io->move(io->ctx,VT_CONFIG,VT_OLD))return vi_match(io,VT_CONFIG,original,n,scratch,cap)?VI_RENAME:VI_RECOVERY;
 if(!vi_match(io,VT_OLD,original,n,scratch,cap)||!vi_absent(io,VT_CONFIG,scratch,cap))return vi_restore(io,original,n,scratch,cap)?VI_RENAME:VI_RECOVERY;
 if(io->move(io->ctx,VT_TEMP,VT_CONFIG))return vi_restore(io,original,n,scratch,cap)?VI_RENAME:VI_RECOVERY;
 if(vi_match(io,VT_CONFIG,next,m,scratch,cap))return VI_OK;
 /* Keep both originals. Move only the exact planned candidate back to its
  * absent staging path; never move an unexpected external modification. */
 if(vi_match(io,VT_CONFIG,next,m,scratch,cap)&&vi_absent(io,VT_TEMP,scratch,cap)&&!io->move(io->ctx,VT_CONFIG,VT_TEMP)&&vi_restore(io,original,n,scratch,cap))return VI_VERIFY;
 return VI_RECOVERY;
}
#endif
