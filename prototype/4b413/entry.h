#ifndef VT_DYNAMIC_ENTRY_H
#define VT_DYNAMIC_ENTRY_H
#include "control.h"
/* Helper is loaded AFTER the kernel, just like the reviewed LAN41 launcher.
 * Rust owns the live authenticated map and relay; these callbacks accept
 * ciphertext only. Caller must stop on any map change before another tick. */
enum { DE_ABI=0x5654443c };
typedef int (*DESend)(void *,unsigned,const uint8_t *,size_t);
typedef int (*DERecv)(void *,unsigned,uint8_t *,size_t,size_t *);
typedef struct {uint32_t abi,size;int (*start)(const uint8_t *,uint32_t);int (*tick)(void);int (*bind)(void *,DESend,DERecv,uint64_t *);int (*step)(void);int (*stop)(void);int (*finish)(void);int (*drain)(unsigned);void (*observe)(unsigned);int (*resume)(uint32_t);int (*sync)(uint32_t);} DE;
#endif
