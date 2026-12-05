#ifndef VT_SIMPLE_OWNER_H
#define VT_SIMPLE_OWNER_H
#include <stdint.h>
/* Proposed sole authority for daemon ownership. Kernel serializes every
 * transition. A status-file timeout is NEVER permission to reuse ownership. */
typedef struct { uint32_t pid,tid,generation; unsigned fenced; } VtOwner;
enum VtAction { VT_START,VT_ATTACH,VT_RESTART,VT_BUSY };
static inline enum VtAction vt_action(const VtOwner *o,int fresh,int transaction){
 if(transaction||o->fenced)return VT_BUSY;
 if(!o->pid)return VT_START;
 return fresh?VT_ATTACH:VT_RESTART;
}
static inline int vt_claim(VtOwner *o,uint32_t pid,uint32_t tid,int clean){
 if(!pid||!tid||o->pid||o->fenced||!clean||o->generation==UINT32_MAX)return 0;
 o->pid=pid;o->tid=tid;++o->generation;return 1;
}
static inline int vt_admit(const VtOwner *o,uint32_t pid,uint32_t tid,uint32_t generation){
 return !o->fenced&&o->pid&&o->pid==pid&&o->tid==tid&&o->generation==generation;
}
static inline int vt_fence(VtOwner *o,uint32_t generation){
 if(!o->pid||o->generation!=generation)return 0;
 o->fenced=1;return 1;
}
/* OS proof of the exact old incarnation's exit + kernel-owned forwarding
 * drain + kernel-owned route restoration. No callback from dead daemon. */
static inline int vt_release(VtOwner *o,uint32_t generation,int owner_gone,int plane_drained,int routes_restored){
 if(!o->pid||!o->fenced||o->generation!=generation||!owner_gone||!plane_drained||!routes_restored)return 0;
 o->pid=o->tid=0;o->fenced=0;return 1;
}
#endif
