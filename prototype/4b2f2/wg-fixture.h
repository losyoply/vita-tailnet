#ifndef VT_WG_FIXTURE_H
#define VT_WG_FIXTURE_H
#include <stddef.h>
#include <stdint.h>
/* Private, one-worker diagnostic only; no syscall, sockets, or real peer. */
struct wg_diag_ops {
 int (*pull)(void *,uint8_t *,size_t,size_t *);
 int (*inject)(void *,const uint8_t *,size_t);
 void *ctx;
};
#include "lan-contract.h"
int wg_prepare(const Provision *);
int wg_public(uint8_t out[32]);
int wg_handshake_start(uint8_t *,size_t,size_t *);
int wg_handshake_finish(const uint8_t *,size_t,uint8_t *,size_t,size_t *);
unsigned wg_stage(void);
int wg_start(const struct wg_diag_ops *,unsigned);
int wg_ingress(const uint8_t *,size_t);
int wg_replay_rejected(const uint8_t *,size_t);
int wg_poll(uint8_t *,size_t,size_t *); /* 1 wire output, 0 pending, -1 failure */
void wg_stop(void);
#endif
