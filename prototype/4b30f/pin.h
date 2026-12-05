#ifndef VT41_PROCESS_PIN_H
#define VT41_PROCESS_PIN_H
#include <stdint.h>
#include <errno.h>
/* Process object retained across arm, not just a PID. Event latch is
 * irreversible. All methods serialized except atomic event callback. */
typedef struct {void *ctx;int (*refer)(void *,uint32_t,uintptr_t *);int (*release)(void *,uint32_t);int (*observe)(void *,uint32_t,uint32_t *);} PinOps;
typedef struct {PinOps op;uintptr_t object;uint32_t pid,thread,stop;unsigned active,attempted,poison;} Pin;
int pin_open(Pin *,const PinOps *,uint32_t,uint32_t);
int pin_check(Pin *,uint32_t);
int pin_close(Pin *);
void pin_event(Pin *,uint32_t);
#endif
