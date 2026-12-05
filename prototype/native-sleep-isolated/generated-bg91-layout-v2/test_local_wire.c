#include <assert.h>
#include <stdio.h>
#include "local-wire.h"
int main(void){uint8_t f[64];udp_frame(f);assert(ip_checksum(f+14,20)==0);assert(be32(f+26)==PEER_IP&&be32(f+30)==LOCAL_IP&&body_ok(f+42,0));assert(!udp_out(f,64));memcpy(f,peer_mac,6);memcpy(f+6,local_mac,6);w32(f+26,LOCAL_IP);w32(f+30,PEER_IP);w16(f+34,LOCAL_PORT);w16(f+36,PEER_PORT);body(f+42,1);assert(udp_out(f,64));for(unsigned i=0;i<64;i++)assert(!udp_out(f,i));f[63]^=1;assert(!udp_out(f,64));arp_reply(f);assert(!arp_request(f,64));memcpy(f+6,local_mac,6);w16(f+20,1);memcpy(f+22,local_mac,6);w32(f+28,LOCAL_IP);w32(f+38,PEER_IP);assert(arp_request(f,64));assert(!arp_request(f,41));puts("local UDP/ARP builders, checksum, truncation and content gates passed");}
