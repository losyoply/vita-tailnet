#ifndef VT_VITA_CARRIER_H
#define VT_VITA_CARRIER_H
#include "outer-route.h"
#include "mailbox.h"
enum { C_OK=0,C_ARGUMENT=1,C_ENDPOINT=2,C_ROUTE=3,C_SYSCALL=4,C_LENGTH=5,C_SENDER=6 };
typedef struct {OuterSpec spec;int socket,raw_rc;unsigned active,fault,stage;uint32_t query_seq;uint8_t wire[MB_PAYLOAD+1];} Carrier;
/* Caller initializes fresh zeroed Carrier; no routing mutations. */
int carrier_open(Carrier *,const OuterSpec *);
int carrier_send(Carrier *,const uint8_t *,size_t);
int carrier_receive(Carrier *,uint8_t *,size_t,size_t *);
void carrier_close(Carrier *);
#endif
