#ifndef VT_INSTALL_H
#define VT_INSTALL_H
#include <stddef.h>
#include <string.h>
/* Exact owned paths only; never replace arbitrary matching substrings. */
#define VT_TARGET "ur0:tai/vt-tailnet-native-v3bg25.skprx"
#define VT_PRIOR_REPORTER "ur0:tai/vt-tailnet-wake-v3bg14.suprx"
#define VT_REPORTER "ur0:tai/vt-tailnet-wake-v3bg17.suprx"
#define VT_CONFIG "ur0:tai/config.txt"
#define VT_BACKUP "ur0:tai/vt-tailnet-v3bg24-to-25-config-before.bak"
#define VT_TEMP "ur0:tai/vt-tailnet-v3bg24-to-25-config.pending"
#define VT_OLD "ur0:tai/vt-tailnet-v3bg24-to-25-config.rollback"
#define VT_ALT "ux0:tai/config.txt"
#define VT_CAP 65536u
static int vi_eq(const char *s,size_t n,const char *x){return n==strlen(x)&&!memcmp(s,x,n);}
static int vi_managed(const char *s,size_t n){
 static const char *const names[]={"ur0:tai/vt-tailnet-native-v1g.skprx","ur0:tai/vt-tailnet-idle-v1j.skprx","ur0:tai/vt-tailnet-native-v1k.skprx","ur0:tai/vt-tailnet-native-v1m.skprx","ur0:tai/vt-tailnet-native-v1q.skprx","ur0:tai/vt-tailnet-native-v1s.skprx","ur0:tai/vt-tailnet-native-v1t.skprx","ur0:tai/vt-tailnet-native-v1u.skprx","ur0:tai/vt-tailnet-native-v1v.skprx","ur0:tai/vt-tailnet-native-v1w.skprx","ur0:tai/vt-tailnet-native-v1y.skprx","ur0:tai/vt-tailnet-native-v2b.skprx","ur0:tai/vt-tailnet-native-v2c.skprx","ur0:tai/vt-tailnet-native-v2d.skprx","ur0:tai/vt-tailnet-native-v3p1.skprx","ur0:tai/vt-tailnet-native-v3bg1.skprx","ur0:tai/vt-tailnet-native-v3bg2.skprx","ur0:tai/vt-tailnet-native-v3bg3.skprx","ur0:tai/vt-tailnet-native-v3bg4.skprx","ur0:tai/vt-tailnet-native-v3bg5.skprx","ur0:tai/vt-tailnet-native-v3bg6.skprx","ur0:tai/vt-tailnet-native-v3bg7.skprx","ur0:tai/vt-tailnet-native-v3bg8.skprx","ur0:tai/vt-tailnet-native-v3bg9.skprx","ur0:tai/vt-tailnet-native-v3bg10.skprx","ur0:tai/vt-tailnet-native-v3bg11.skprx","ur0:tai/vt-tailnet-native-v3bg12.skprx","ur0:tai/vt-tailnet-native-v3bg13.skprx","ur0:tai/vt-tailnet-native-v3bg14.skprx","ur0:tai/vt-tailnet-native-v3bg15.skprx","ur0:tai/vt-tailnet-native-v3bg16.skprx","ur0:tai/vt-tailnet-native-v3bg17.skprx","ur0:tai/vt-tailnet-native-v3bg18.skprx","ur0:tai/vt-tailnet-native-v3bg19.skprx","ur0:tai/vt-tailnet-native-v3bg20.skprx","ur0:tai/vt-tailnet-native-v3bg21.skprx","ur0:tai/vt-tailnet-native-v3bg22.skprx","ur0:tai/vt-tailnet-native-v3bg23.skprx","ur0:tai/vt-tailnet-native-v3bg24.skprx",VT_TARGET};
 for(unsigned i=0;i<sizeof names/sizeof names[0];i++)if(vi_eq(s,n,names[i]))return 1;
 return 0;
}
static int vi_contains(const char *s,size_t n,const char *x){size_t k=strlen(x);if(k>n)return 0;for(size_t i=0;i<=n-k;i++)if(!memcmp(s+i,x,k))return 1;return 0;}
/* Plan byte-preserving edit, no filesystem mutation. Require a single
 * explicit *KERNEL section and unambiguous managed entry. Preserve CRLF.
 * Insertion before the following section (or EOF), no unrelated edits. */
static int vi_plan_core(const char *in,size_t n,char *out,size_t cap,size_t *len){
 if(!in||!n||n>=VT_CAP||!out||!len||memchr(in,0,n))return -1;
 size_t start=0,end=0,insert=n,oldstart=0,oldend=0;unsigned kernels=0,managed=0;int kernel=0,crlf=0,first_eol=1;
 while(start<n){end=start;while(end<n&&in[end]!='\n')end++;size_t z=end-start;int has_cr=z&&in[start+z-1]=='\r';if(has_cr)z--;size_t next=end<n?end+1:end;
  if(end<n){if(first_eol){crlf=has_cr;first_eol=0;}else if(crlf!=has_cr)return -2;}
  const char *line=in+start;size_t ws=0;while(ws<z&&(line[ws]==' '||line[ws]=='\t'))ws++;if((ws&&ws<z&&line[ws]=='*')||memchr(line,'\r',z))return -5;if(z&&line[0]=='*'){if(kernel)insert=start;kernel=vi_eq(line,z,"*KERNEL");if(kernel){if(++kernels!=1)return -3;insert=n;}}
  else if(z&&line[0]!='#'){
   if(vi_managed(line,z)){if(!kernel||++managed!=1)return -4;oldstart=start;oldend=next;}
   else if(vi_eq(line,z,VT_REPORTER)||vi_eq(line,z,VT_PRIOR_REPORTER)){}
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
/* First validate and edit only KERNEL; then validate the exact Shell
 * section and insert reporter if absent. Never silently add a new section. */
static int vi_plan(const char *in,size_t n,char *out,size_t cap,size_t *len){
 int rc=vi_plan_core(in,n,out,cap,len);if(rc<0)return rc;
 size_t at=0,prior=0,prior_end=0;unsigned mains=0,reporters=0;int shell=0;
 while(at<*len){size_t e=at;while(e<*len&&out[e]!='\n')e++;size_t z=e-at;
  if(z&&out[e-1]=='\r')z--;
  const char *l=out+at;size_t next=e<*len?e+1:e;
  if(z&&l[0]=='*'){shell=vi_eq(l,z,"*main");if(shell&&++mains!=1)return -8;}
  else if(vi_eq(l,z,VT_REPORTER)||vi_eq(l,z,VT_PRIOR_REPORTER)){if(!shell||++reporters!=1)return -9;prior=at;prior_end=next;}
  at=next;
 }
 if(mains!=1)return -8;
 /* Loader is the sole authority for reporter startup. Remove exact old
 * or new managed main entry, preserve all other plugin bytes. */
 if(reporters){memmove(out+prior,out+prior_end,*len-prior_end);*len-=prior_end-prior;return 1;}
 return rc;
#if 0
 const char *eol=crlf?"\r\n":"\n";size_t el=strlen(eol),pl=strlen(VT_REPORTER),lead=insert&&out[insert-1]!='\n'?el:0;
 size_t extra=lead+pl+el;if(*len+extra>=cap)return -7;
 memmove(out+insert+extra,out+insert,*len-insert);size_t w=insert;
 if(lead){memcpy(out+w,eol,lead);w+=lead;}memcpy(out+w,VT_REPORTER,pl);w+=pl;memcpy(out+w,eol,el);*len+=extra;return 1;
#endif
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
/* Shared config transaction; payload verification can stream from disk. */
static inline int vi_commit_config(VInstallIO *io,const char *original,size_t n,const char *next,size_t m,void *scratch,size_t cap,int (*verify)(void *),void *verify_ctx){
 size_t z=0;if(!io||!original||!next||!scratch||n>cap||m>cap||!verify)return VI_READ;
 if(io->read(io->ctx,VT_ALT,scratch,cap,&z)!=1)return VI_ALT;
 if(!vi_match(io,VT_CONFIG,original,n,scratch,cap))return VI_RACE;
 if(n==m&&!memcmp(original,next,n))return verify(verify_ctx)?VI_ALREADY:VI_PAYLOAD;
 if(!vi_ensure(io,VT_BACKUP,original,n,scratch,cap))return VI_BACKUP;
 if(!vi_ensure(io,VT_TEMP,next,m,scratch,cap))return VI_TEMP;
 if(io->read(io->ctx,VT_ALT,scratch,cap,&z)!=1||!vi_match(io,VT_CONFIG,original,n,scratch,cap)||!vi_match(io,VT_BACKUP,original,n,scratch,cap)||!verify(verify_ctx)||!vi_match(io,VT_TEMP,next,m,scratch,cap)||!vi_absent(io,VT_OLD,scratch,cap))return VI_RACE;
 if(io->move(io->ctx,VT_CONFIG,VT_OLD))return vi_match(io,VT_CONFIG,original,n,scratch,cap)?VI_RENAME:VI_RECOVERY;
 if(!vi_match(io,VT_OLD,original,n,scratch,cap)||!vi_absent(io,VT_CONFIG,scratch,cap))return vi_restore(io,original,n,scratch,cap)?VI_RENAME:VI_RECOVERY;
 if(io->move(io->ctx,VT_TEMP,VT_CONFIG))return vi_restore(io,original,n,scratch,cap)?VI_RENAME:VI_RECOVERY;
 if(vi_match(io,VT_CONFIG,next,m,scratch,cap))return VI_OK;
 /* Keep both originals. Move only the exact planned candidate back to its
  * absent staging path; never move an unexpected external modification. */
 if(vi_match(io,VT_CONFIG,next,m,scratch,cap)&&vi_absent(io,VT_TEMP,scratch,cap)&&!io->move(io->ctx,VT_CONFIG,VT_TEMP)&&vi_restore(io,original,n,scratch,cap))return VI_VERIFY;
 return VI_RECOVERY;
}
typedef struct {VInstallIO *io;const void *payload,*reporter;size_t pn,rn;void *scratch;size_t cap;} VInstallPayloadCheck;
static inline int vi_verify_memory_payload(void *v){VInstallPayloadCheck *p=v;return vi_match(p->io,VT_TARGET,p->payload,p->pn,p->scratch,p->cap)&&vi_match(p->io,VT_REPORTER,p->reporter,p->rn,p->scratch,p->cap);}
static inline int vi_install(VInstallIO *io,const char *original,size_t n,const char *next,size_t m,const void *payload,size_t pn,const void *reporter,size_t rn,void *scratch,size_t cap){
 size_t z=0;if(!io||!original||!next||!payload||!pn||!reporter||!rn||rn>cap||!scratch||n>cap||m>cap||pn>cap)return VI_READ;
 if(io->read(io->ctx,VT_ALT,scratch,cap,&z)!=1)return VI_ALT;
 if(!vi_match(io,VT_CONFIG,original,n,scratch,cap))return VI_RACE;
 VInstallPayloadCheck check={io,payload,reporter,pn,rn,scratch,cap};
 if(n!=m||memcmp(original,next,n)){if(!vi_ensure(io,VT_TARGET,payload,pn,scratch,cap)||!vi_ensure(io,VT_REPORTER,reporter,rn,scratch,cap))return VI_PAYLOAD;}
 return vi_commit_config(io,original,n,next,m,scratch,cap,vi_verify_memory_payload,&check);
}
#endif
