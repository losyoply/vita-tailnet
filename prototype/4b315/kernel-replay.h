#ifndef VT41_KERNEL_REPLAY_H
#define VT41_KERNEL_REPLAY_H
#include "../4b30f/kernel-scope.h"
typedef struct {uint32_t ip;int masked;size_t n;uint8_t b[RCAP];} Replay;
extern const Replay packets[32];
#endif
