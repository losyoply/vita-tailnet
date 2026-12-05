#ifndef VT_SHARED_POLICY_H
#define VT_SHARED_POLICY_H
#include <stdint.h>
/* SceShell reports one-based selected-buffer indices. Reference:
 * libvita2d vita2d_start_drawing_advanced: (index + 1) % 2. */
static inline int vt_shared_back_index(int index){
 return index==1?0:index==2?1:-1;
}
static inline int vt_shared_geometry(uintptr_t a,uintptr_t b,int size,int stride,int width,int height,int index){
 if(!a||b<=a||size<=0||width!=960||height!=544||stride<960||stride>2048||vt_shared_back_index(index)<0)return 0;
 uint64_t n=(uint64_t)stride*544u*4u,offset=(uint64_t)(b-a);
 return offset>=n&&offset<=(uint64_t)size&&n<=(uint64_t)size-offset;
}
#endif
