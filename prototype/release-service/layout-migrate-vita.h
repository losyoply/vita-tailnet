#ifndef VT_LAYOUT_MIGRATE_VITA_H
#define VT_LAYOUT_MIGRATE_VITA_H
#include "../release-ui/layout-dirs.h"
#include "layout-policy.h"
#include <psp2/io/dirent.h>
/* First claimed child only: no native attachment and no old owner. Never
 * read identity bytes, overwrite a destination, or delete an unknown file. */
static int layout_probe(const char *p,SceOff size){SceIoStat st={0};int r=sceIoGetstat(p,&st);if((uint32_t)r==0x80010002u)return 0;if(r<0||!SCE_S_ISREG(st.st_mode)||(size>=0&&st.st_size!=size))return -1;return 1;}
static int layout_move(const char *a,const char *b,SceOff size,int gate){int x=layout_probe(a,size),y=layout_probe(b,size);if(!layout_pair_ok(x,y)||!cold_owner(gate))return 0;if(!x)return 1;return sceIoRename(a,b)>=0&&layout_probe(a,size)==0&&layout_probe(b,size)==1;}
static int layout_remove(const char *p,int gate){int x=layout_probe(p,-1);if(x<0||!cold_owner(gate))return 0;if(!x)return 1;return sceIoRemove(p)>=0&&layout_probe(p,-1)==0;}
static int layout_runtime_name(const char *name,int old){for(unsigned i=0;i<sizeof cold_paths/sizeof cold_paths[0];i++){const char *leaf=strrchr(cold_paths[i],'/');if(leaf&&!strcmp(name,leaf+1))return 1;}if(layout_epoch_name(name,"vita-tailnet-rearm-91.txt")||layout_epoch_name(name,"vita-tailnet-resume-91.txt"))return 1;if(!strcmp(name,"vita-tailnet-abort-93.txt")||!strcmp(name,"vita-tailnet-watchdog-93.txt"))return 1;return !old&&!strcmp(name,"transport.txt");}
/* Reopen after each removal rather than relying on FAT iteration while
 * changing a directory. Bound the number of owned files per boot. */
static int layout_sweep(const char *dir,int old,int remove,int gate){for(unsigned pass=0;pass<512;pass++){SceUID d=sceIoDopen(dir);if(d<0)return (uint32_t)d==0x80010002u?1:0;SceIoDirent ent={0};int r,found=0;char path[180];while((r=sceIoDread(d,&ent))>0){if(!layout_runtime_name(ent.d_name,old))continue;int n=snprintf(path,sizeof path,"%s/%s",dir,ent.d_name);if(n<=0||n>=(int)sizeof path||!SCE_S_ISREG(ent.d_stat.st_mode)){sceIoDclose(d);return 0;}found=1;break;}int c=sceIoDclose(d);if(r<0||c<0)return 0;if(!found)return 1;if(!remove||!layout_remove(path,gate))return 0;}return 0;}
static int layout_prepare(unsigned ticket,int gate){
 static const char *const old[]={"ux0:data/VitaTailnet-control/selection.0","ux0:data/VitaTailnet-control/selection.1","ux0:data/vt-login-identity-v1.bin"};
 static const char *const next[]={VT_CONTROL_DIR "/selection.0",VT_CONTROL_DIR "/selection.1",VT_IDENTITY};
 static const SceOff sizes[]={184,184,132};
 static const char *const retired[]={"ux0:data/VitaTailnet-control/status.0","ux0:data/VitaTailnet-control/status.1","ux0:data/VitaTailnet-control/request.0","ux0:data/VitaTailnet-control/request.1","ux0:data/vita-tailnet-login-v2.initial","ux0:data/vita-tailnet-login-v2.command","ux0:data/vita-tailnet-login-v2.status","ux0:data/vita-tailnet-ui-cpu84.txt","ux0:data/vt-login-foreground-v1.txt"};
 if(!cold_owner(gate)||!vt_layout_dirs())return 0;
 int legacy=0;for(unsigned i=0;i<3;i++){int x=layout_probe(old[i],sizes[i]),y=layout_probe(next[i],sizes[i]);if(!layout_pair_ok(x,y))return 0;legacy|=x;}
 if(ticket!=1)return !legacy&&layout_sweep(VT_ROOT "/runtime",0,0,gate)&&layout_sweep("ux0:data",1,0,gate);
 if(!cold_interfaces())return 0;
 /* Selections first, identity last; a failed/partial migration can be
  * resumed on the next cold boot without overwriting either account. */
 for(unsigned i=0;i<3;i++)if(!layout_move(old[i],next[i],sizes[i],gate))return 0;
 for(unsigned i=0;i<sizeof retired/sizeof retired[0];i++)if(!layout_remove(retired[i],gate))return 0;
 /* Only succeeds on empty legacy control directory. Unrecognized user
  * files there are never removed. */
 (void)sceIoRmdir("ux0:data/VitaTailnet-control");
 return layout_sweep("ux0:data",1,1,gate)&&layout_sweep(VT_ROOT "/runtime",0,1,gate)&&cold_owner(gate)&&cold_interfaces();
}
#endif
