#include <assert.h>
#include <stdio.h>
#include "multi-wire.h"
int main(void){uint8_t f[FRAME_MAX+2],b[BODY_MAX];unsigned total=0;
 for(unsigned seq=0;seq<ROUND_COUNT;seq++){unsigned n=round_size(seq);assert(test_size(n));memset(f,0xa5,sizeof f);assert(round_frame(f+1,n,seq));uint8_t *p=f+1;assert(f[0]==0xa5&&f[n+1]==0xa5);assert(ip_checksum(p+14,20)==0);assert(be16(p+16)==n-14&&be16(p+38)==n-34);assert(round_body_ok(p+42,n-42,0,seq));assert(!round_out(p,n,seq));
 memcpy(p,peer_mac,6);memcpy(p+6,local_mac,6);w32(p+26,LOCAL_IP);w32(p+30,PEER_IP);w16(p+34,LOCAL_PORT);w16(p+36,PEER_PORT);round_body(p+42,n-42,1,seq);assert(round_out(p,n,seq));for(unsigned i=0;i<n;i++)assert(!round_out(p,i,seq));p[n-1]^=1;assert(!round_out(p,n,seq));
 round_body(b,n-42,1,seq);assert(round_body_ok(b,n-42,1,seq));assert(!round_body_ok(b,n-42,0,seq));assert(!round_body_ok(b,n-42,1,(seq+6)%ROUND_COUNT));total+=n-42;}
 assert(!round_size(ROUND_COUNT));assert(!round_frame(f,65,0));printf("12 sequenced rounds, %u bytes each direction, bounds and stale payload rejection passed\n",total);}
