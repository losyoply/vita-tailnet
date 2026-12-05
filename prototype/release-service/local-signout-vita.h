#ifndef VT_LOCAL_SIGNOUT_VITA_H
#define VT_LOCAL_SIGNOUT_VITA_H
/* Only the first claimed child after a normal reboot may erase account
 * state. The non-unloadable resident module cannot safely sign out in place.
 * This is local credential removal, not cloud node revocation or secure
 * erasure on FAT. Never read, back up, log or export identity bytes. */
static int vt_local_signout(unsigned ticket,int gate){
 static const char *const paths[]={
  VT_CONTROL_DIR "/status.0",VT_CONTROL_DIR "/status.1",
  VT_CONTROL_DIR "/selection.0",VT_CONTROL_DIR "/selection.1",
  VT_CONTROL_DIR "/request.0",VT_CONTROL_DIR "/request.1",
  VT_IDENTITY};
 enum { N=sizeof paths/sizeof paths[0] };unsigned mask=0;SceIoStat st={0};
 if(ticket!=1||!cold_owner(gate)||!cold_interfaces())return 0;
 /* Validate every target before mutation. Keep the identity last: a
  * partial cache cleanup cannot accidentally switch the authorized node. */
 for(unsigned i=0;i<N;i++){int r=sceIoGetstat(paths[i],&st);if((uint32_t)r==0x80010002u)continue;if(r<0||!SCE_S_ISREG(st.st_mode))return 0;mask|=1u<<i;}
 for(unsigned i=0;i<N;i++)if(mask&(1u<<i)){
  if(!cold_owner(gate))return 0;
  if(i==N-1){for(unsigned j=0;j<N-1;j++)if((uint32_t)sceIoGetstat(paths[j],&st)!=0x80010002u)return 0;}
  if(sceIoGetstat(paths[i],&st)<0||!SCE_S_ISREG(st.st_mode)||sceIoRemove(paths[i])<0||(uint32_t)sceIoGetstat(paths[i],&st)!=0x80010002u)return 0;
 }
 for(unsigned i=0;i<N;i++)if((uint32_t)sceIoGetstat(paths[i],&st)!=0x80010002u)return 0;
 return 1;
}
#endif
