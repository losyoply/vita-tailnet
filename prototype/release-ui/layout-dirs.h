#ifndef VT_LAYOUT_DIRS_H
#define VT_LAYOUT_DIRS_H
#include "data-layout.h"
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#ifdef VT_LAYOUT_V2
static inline int vt_ensure_dir(const char *p){SceIoStat st={0};int r=sceIoGetstat(p,&st);if(!r)return SCE_S_ISDIR(st.st_mode);if((uint32_t)r!=0x80010002u)return 0;(void)sceIoMkdir(p,0777);return sceIoGetstat(p,&st)>=0&&SCE_S_ISDIR(st.st_mode);}
static inline int vt_layout_dirs(void){return vt_ensure_dir(VT_ROOT)&&vt_ensure_dir(VT_CONTROL_DIR)&&vt_ensure_dir(VT_ROOT "/runtime");}
static inline int vt_identity_file(const char *p){SceIoStat st={0};return sceIoGetstat(p,&st)>=0&&SCE_S_ISREG(st.st_mode)&&st.st_size==132;}
#endif
#endif
