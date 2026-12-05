#ifndef VT_LOGIN_WORKER_H
#define VT_LOGIN_WORKER_H
#include <stdint.h>
#include "../release-ui/login-protocol.h"
/* ARM static-library boundary. The caller owns initialization, wake/stop
 * admission and all IPC. publish copies exactly VT_LOGIN_QR_BYTES for QR
 * plus a validated URL (length supplied, no NUL assumed), or accepts
 * NULL/0 for WAIT; pointers are only valid during the callback.
 * Return 0 on publication success, nonzero to refuse. live returns 1 only
 * while this session is admitted. Never log the QR or callback pointers.
 * 0: server authorization confirmed, -1: failed, -2: cancelled. A caller
 * must independently prove descriptor/thread retirement before rearming
 * or promoting an authorized session into the VPN service. */
typedef int (*VLoginPublish)(void *ctx,uint32_t phase,const uint8_t *bits,uint32_t side,const char *url,uint32_t len);
typedef int (*VLoginLive)(void *ctx);
extern int vt_bg_login_enroll(void *ctx,VLoginPublish publish,VLoginLive live);
#endif
