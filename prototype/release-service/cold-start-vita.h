#ifndef VT_COLD_START_VITA_H
#define VT_COLD_START_VITA_H
/* Included only in the isolated cold-start child. Never archive identity,
 * account data, selection, IPC, config, or arbitrary files. No native
 * attach, route writes, unload, forced cleanup, or credential reads. */
#include "cold-start-policy.h"
static const char *const cold_paths[]={REPORT,LOADER,GATE,ALLOC_GATE,ALLOC_REPORT,IO_REPORT,CONFIG_GATE,LINK_GATE,RUN_GATE,CLEAN_GATE,STOP_GATE,PARK_GATE,REARM_GATE,RESUME_GATE,PARK_GATE2,REARM_GATE2,RESUME_GATE2};
static int cold_owner(int gate){return gate>=0&&vtWakeGate()==gate&&vtBackgroundShouldStop()==0;}
static int cold_interfaces(void){
 prepare(&base);int a=sceNetSyscallGetIfList(base.data,COUNT);
 prepare(&again);int b=sceNetSyscallGetIfList(again.data,COUNT);
 if(a>=(int)COUNT||b>=(int)COUNT||!stable_names(&base,a,&again,b)||!preserved_indices(&base,a,&again,b)||locate(&base,a,"lo0")<0||locate(&base,a,"wlan0")<0)return 0;
 for(int i=0;i<a;i++)if(!strncmp((const char*)row(&base,i),"other",5))return 0;
 return 1;
}
#ifdef VT_LAYOUT_V2
#include "layout-migrate-vita.h"
static int vt_cold_prepare(unsigned ticket,int gate,uint64_t cookie){
#ifdef VT_SIMPLE_RETAINED
 if(cookie&&ticket>1&&!cold_interfaces())return cold_owner(gate)&&vt_layout_dirs()&&sl_reuse_prepare(gate);
#endif
 return cookie&&layout_prepare(ticket,gate);
}
#else
static int vt_cold_prepare(unsigned ticket,int gate,uint64_t cookie){
 enum { N=sizeof cold_paths/sizeof cold_paths[0] };unsigned present=0,mask=0;SceIoStat st={0};
 if(!cold_owner(gate)||!cookie)return 0;
 for(unsigned i=0;i<N;i++){int r=sceIoGetstat(cold_paths[i],&st);if((uint32_t)r==0x80010002u)continue;if(r<0||!SCE_S_ISREG(st.st_mode))return 0;mask|=1u<<i;present++;}
 unsigned plan=cold_plan(1,present,ticket,cold_owner(gate),present&&ticket==1&&cold_interfaces());
 if(plan==COLD_NOTHING)return 1;
 if(plan!=COLD_ARCHIVE||!cold_owner(gate))return 0;
 char dir[100];int n=snprintf(dir,sizeof dir,"ux0:data/vita-tailnet-archive-%08x%08x",(unsigned)(cookie>>32),(unsigned)cookie);
 if(n<=0||n>=(int)sizeof dir||(uint32_t)sceIoGetstat(dir,&st)!=0x80010002u||sceIoMkdir(dir,0777)<0)return 0;
 for(unsigned i=0;i<N;i++)if(mask&(1u<<i)){
  char dst[180];const char *leaf=strrchr(cold_paths[i],'/');if(!leaf)return 0;
  n=snprintf(dst,sizeof dst,"%s%s",dir,leaf);if(n<=0||n>=(int)sizeof dst||!cold_owner(gate))return 0;
  if((uint32_t)sceIoGetstat(dst,&st)!=0x80010002u||sceIoGetstat(cold_paths[i],&st)<0||!SCE_S_ISREG(st.st_mode))return 0;
  SceOff size=st.st_size;if(sceIoRename(cold_paths[i],dst)<0||(uint32_t)sceIoGetstat(cold_paths[i],&st)!=0x80010002u||sceIoGetstat(dst,&st)<0||!SCE_S_ISREG(st.st_mode)||st.st_size!=size)return 0;
 }
 for(unsigned i=0;i<N;i++)if((uint32_t)sceIoGetstat(cold_paths[i],&st)!=0x80010002u)return 0;
 return cold_owner(gate)&&cold_interfaces();
}
#endif
#endif
