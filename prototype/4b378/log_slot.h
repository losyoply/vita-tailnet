#ifndef VT_LOG_SLOT_H
#define VT_LOG_SLOT_H
/* Never overwrite previous session evidence. Bounded scan, only ENOENT
 * is a free slot; any other filesystem error aborts the request. */
#define VT_LOG_SLOTS 256u
static inline int vt_log_slot(void *ctx,int (*probe)(void *,unsigned),unsigned *slot){
 for(unsigned i=0;i<VT_LOG_SLOTS;i++){
  int rc=probe(ctx,i);
  if(rc==1){*slot=i;return 0;}
  if(rc!=0)return -1;
 }
 return -1;
}
static inline void vt_log_name(char *path,unsigned i){
 const char base[]="ux0:data/vt-ui-session-000.txt";
 unsigned n=0;for(;n<sizeof base;n++)path[n]=base[n];
 path[n-8]='0'+i/100;
 path[n-7]='0'+(i/10)%10;
 path[n-6]='0'+i%10;
}
#endif
