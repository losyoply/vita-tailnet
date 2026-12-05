#ifndef VT_PILOT69_API_H
#define VT_PILOT69_API_H
typedef struct {int (*event)(void);int (*pilot)(void *,unsigned);} NativeEventAPI;
#endif
