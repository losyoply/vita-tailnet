/* Included by the generated BG75 user launcher after the pilot route
 * functions. Nonblocking native TCP socket, not a synthetic TCP packet
 * generator. Only the selected authenticated peer and fixed test port. */
enum { TCP75_BYTES=16384,TCP75_CHUNK=2048,TCP75_LOCAL=48254,TCP75_PEER=48253 };
static unsigned tcp75_phase,tcp75_tx,tcp75_rx,tcp75_shutdown;
static uint64_t tcp75_deadline,tcp75_done_at;
static uint8_t tcp75_buf[TCP75_CHUNK];
static uint8_t tcp75_byte(unsigned i){return (uint8_t)(pilot_msg.nonce[i%P69_BODY]^(i*17u)^((i>>8)*37u));}
static int tcp75_error(int stage,int rc){record(pilot_log,"tcp_fixture_error_stage",stage);record(pilot_log,"tcp_fixture_error_rc",rc);return -1;}
static int tcp75_start(void){
 pilot_udp=sceNetSyscallSocket("vt75_tcp",SCE_NET_AF_INET,SCE_NET_SOCK_STREAM,0);record(pilot_log,"tcp_socket_rc",pilot_udp);if(pilot_udp<0)return -1;
 int yes=1,got=0;unsigned n=sizeof got;
 int rc=sceNetSetsockopt(pilot_udp,SCE_NET_SOL_SOCKET,SCE_NET_SO_NBIO,&yes,sizeof yes);if(rc)return tcp75_error(1,rc);
 rc=sceNetGetsockopt(pilot_udp,SCE_NET_SOL_SOCKET,SCE_NET_SO_NBIO,&got,&n);if(rc||n!=sizeof got||got!=1)return tcp75_error(2,rc);
 TestSin a;set_sin(&a,pilot_msg.own,TCP75_LOCAL);rc=sceNetSyscallBind(pilot_udp,&a,sizeof a);if(rc)return tcp75_error(3,rc);
 set_sin(&a,pilot_msg.peer,TCP75_PEER);rc=sceNetSyscallConnect(pilot_udp,&a,sizeof a);record(pilot_log,"tcp_connect_rc",rc);
 if(rc&&rc!=-SCE_NET_EINPROGRESS&&rc!=-SCE_NET_EWOULDBLOCK)return tcp75_error(4,rc);
 tcp75_phase=1;tcp75_tx=tcp75_rx=tcp75_shutdown=0;tcp75_deadline=sceKernelGetSystemTimeWide()+20000000ull;return 0;
}
static int tcp75_exact(TestSin a,unsigned n,uint32_t ip,unsigned port){return n==sizeof a&&a.len==16&&a.family==2&&a.addr==__builtin_bswap32(ip)&&a.port==__builtin_bswap16(port);}
int vt_fp_tick(void){
 if(!pilot_armed||!pilot_epoch()||pilot_udp<0)return -1;
 uint64_t now=sceKernelGetSystemTimeWide();if(tcp75_phase==4)return now>=tcp75_done_at?1:0;
 if(now>=tcp75_deadline)return tcp75_error(5,tcp75_phase);
 if(tcp75_phase==1){TestSin a={0};unsigned n=sizeof a;int rc=sceNetSyscallGetpeername(pilot_udp,&a,&n);if(rc==-SCE_NET_ENOTCONN||rc==-SCE_NET_EINPROGRESS||rc==-SCE_NET_EWOULDBLOCK)return 0;if(rc||!tcp75_exact(a,n,pilot_msg.peer,TCP75_PEER))return tcp75_error(6,rc);
  memset(&a,0,sizeof a);n=sizeof a;rc=sceNetSyscallGetsockname(pilot_udp,&a,&n);if(rc||!tcp75_exact(a,n,pilot_msg.own,TCP75_LOCAL))return tcp75_error(7,rc);tcp75_phase=2;record(pilot_log,"tcp_established",1);tcp75_deadline=now+20000000ull;}
 if(tcp75_phase==2&&tcp75_tx<TCP75_BYTES&&tcp75_tx-tcp75_rx<TCP75_CHUNK){unsigned z=TCP75_CHUNK-(tcp75_tx-tcp75_rx);if(z>TCP75_BYTES-tcp75_tx)z=TCP75_BYTES-tcp75_tx;for(unsigned i=0;i<z;i++)tcp75_buf[i]=tcp75_byte(tcp75_tx+i);SceNetIovec v={tcp75_buf,z};SceNetMsghdr h={0};h.msg_iov=&v;h.msg_iovlen=1;int rc=sceNetSyscallSendmsg(pilot_udp,&h,SCE_NET_MSG_DONTWAIT);if(rc!=-SCE_NET_EWOULDBLOCK){if(rc<=0||(unsigned)rc>z)return tcp75_error(8,rc);tcp75_tx+=(unsigned)rc;tcp75_deadline=now+20000000ull;record(pilot_log,"tcp_bytes_sent",tcp75_tx);}}
 if(tcp75_phase==2||tcp75_phase==3){SceNetIovec v={tcp75_buf,sizeof tcp75_buf};SceNetMsghdr h={0};h.msg_iov=&v;h.msg_iovlen=1;int rc=sceNetSyscallRecvmsg(pilot_udp,&h,SCE_NET_MSG_DONTWAIT);if(rc!=-SCE_NET_EWOULDBLOCK){if(rc<0||(unsigned)rc>TCP75_BYTES-tcp75_rx)return tcp75_error(9,rc);if(!rc){if(tcp75_phase!=3||tcp75_rx!=TCP75_BYTES)return tcp75_error(10,rc);tcp75_phase=4;tcp75_done_at=now+2000000ull;record(pilot_log,"tcp_eof",1);return 0;}for(int i=0;i<rc;i++)if(tcp75_buf[i]!=tcp75_byte(tcp75_rx+(unsigned)i))return tcp75_error(11,(int)(tcp75_rx+i));tcp75_rx+=(unsigned)rc;tcp75_deadline=now+20000000ull;record(pilot_log,"tcp_bytes_received",tcp75_rx);}}
 if(tcp75_phase==2&&tcp75_tx==TCP75_BYTES&&tcp75_rx==TCP75_BYTES){int rc=sceNetSyscallShutdown(pilot_udp,SCE_NET_SHUT_WR);if(rc)return tcp75_error(12,rc);tcp75_shutdown=1;tcp75_phase=3;record(pilot_log,"tcp_half_close",1);tcp75_deadline=now+20000000ull;}
 return 0;
}
