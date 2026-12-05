#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include "wg-fixture.h"
#include "multi-wire.h"
static uint8_t got[FRAME_MAX],outgoing[FRAME_MAX],expected[FRAME_MAX];
static size_t got_len,out_len;
static unsigned queued,injected;
static int pull(void *ctx,uint8_t *p,size_t cap,size_t *n){(void)ctx;*n=0;if(!queued)return EAGAIN;assert(out_len<=cap);memcpy(p,outgoing,out_len);*n=out_len;queued=0;return 0;}
static int inject(void *ctx,const uint8_t *p,size_t n){(void)ctx;assert(n>=64&&n<=FRAME_MAX);memcpy(got,p,n);got_len=n;++injected;return 0;}
static const struct wg_diag_ops ops={pull,inject,NULL};
int main(void){
 for(unsigned cycle=0;cycle<3;cycle++){
  assert(wg_prepare());assert(!wg_start(&ops,0));assert(wg_start(&ops,4));assert(!wg_start(&ops,4));
  for(unsigned seq=0;seq<ROUND_COUNT;seq++){
   unsigned n=round_size(seq);assert(round_frame(expected,n,seq));unsigned before=injected;assert(wg_ingress(seq));assert(injected==before+1&&got_len==n&&!memcmp(got,expected,n));assert(wg_replay_rejected());assert(injected==before+1);
   assert(wg_poll(seq)==0);
   if(seq==0){arp_reply(outgoing);memset(outgoing,255,6);memcpy(outgoing+6,local_mac,6);w16(outgoing+20,1);memcpy(outgoing+22,local_mac,6);w32(outgoing+28,LOCAL_IP);w32(outgoing+38,PEER_IP);out_len=64;queued=1;assert(wg_poll(seq)==0);assert(got_len==64&&be16(got+20)==2);}
   memcpy(outgoing,expected,n);memcpy(outgoing,peer_mac,6);memcpy(outgoing+6,local_mac,6);w32(outgoing+26,LOCAL_IP);w32(outgoing+30,PEER_IP);w16(outgoing+34,LOCAL_PORT);w16(outgoing+36,PEER_PORT);w16(outgoing+24,0);w16(outgoing+24,ip_checksum(outgoing+14,20));round_body(outgoing+42,n-42,1,seq);out_len=n;queued=1;assert(wg_poll(seq)==1);assert(!queued);
  }
  wg_stop();assert(!wg_ingress(0));assert(wg_poll(0)==-1);
 }
 puts("isolated fixture: 3 handshakes, 36 bidirectional encrypted rounds, replay rejection and teardown");
}
