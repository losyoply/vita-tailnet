"""Independent continuous selected-peer transport acceptance. BG71 remains
unchanged. Bounded fixture, not yet autonomous suspend or multi-peer."""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg72';g.mkdir(exist_ok=True)
for f in (p/'generated-bg71-single').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-71.txt','-72.txt'),('VT71-','VT72-'),('0x71,','0x72,'),('vt_attach_bg71.skprx','vt_attach_bg72.skprx'),('vt_event_bg71.suprx','vt_event_bg72.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('pilot70-wire.h','P69_LEN=50','P69_LEN=1420')
edit('pilot70-wire.h','ip[P69_LEN],reserved[2],key[32]','ip[P69_LEN],key[32]')
edit('pilot70-wire.h','sizeof(P69Message)==136','sizeof(P69Message)==1504')
# The nonce now identifies the acceptance fixture, not a restriction on
# ordinary selected-peer TCP/UDP packets. PacketChannel validates checksums,
# addresses and authenticated reverse-flow authorization.
x=g/'pilot70-wire.h';t=x.read_text();a=t.index('static inline int p69_ip(');b=t.index('static inline int p69_start_valid',a);x.write_text(t[:a]+'''static inline int p69_ip(const uint8_t *p,unsigned n,const P69Message *s,int incoming){
 return p&&s&&n>=28&&n<=P69_LEN&&p[0]==0x45&&p69_u16(p+2)==n&&!(p69_u16(p+6)&0xbfff)&&p[8]&&(p[9]==6||p[9]==17)&&p69_u32(p+12)==(incoming?s->peer:s->own)&&p69_u32(p+16)==(incoming?s->own:s->peer);
}
'''+t[b:])
edit('pilot70-kernel.h','P69Message m={0};','static P69Message m;memset(&m,0,sizeof m);')
edit('pilot70-kernel.h','if(p69_out||p69_sent){','if(p69_out){')
edit('pilot70-kernel.h','m.len=P69_LEN;memcpy(m.ip,p71_scratch,P69_LEN);','m.len=(uint32_t)z;memcpy(m.ip,p71_scratch,z);')
edit('pilot70-kernel.h','if(!p69_out||p69_sent){','if(!p69_out){')
edit('pilot70-kernel.h','p69_out=0;p69_sent=1;','p69_out=0;p69_sent++;')
edit('pilot70-kernel.h','if(p69_received||!p69_sent||!p69_ip','if(!p69_ip')
edit('pilot70-kernel.h','if(!rc)p69_received=1;','if(!rc)p69_received++;')
edit('pilot70-kernel.h','unlock:p69_leave();','unlock:memset(&m,0,sizeof m);p69_leave();')
edit('pilot70-kernel.h','if(!p71_ready(v,t)||n!=64)','if(!p71_ready(v,t)||!tf_capacity(n))')
edit('pilot70-kernel.h','i<1800&&np_kernel_io()','i<18000&&np_kernel_io()')
edit('pilot70-kernel.h','&b,i*100u','&b,i*10u')
edit('pilot70-kernel.h','dp_step(&p71_plane,i*100u)','dp_step(&p71_plane,i*10u)')
edit('pilot70-kernel.h','p69_sent&&p69_received&&p71_plane.edge.peer[0].injected==1','p69_sent>=12&&p69_received>=12&&p71_plane.edge.peer[0].injected>=12')
edit('pilot70-kernel.h','  ksceKernelDelayThread(100000);','  ksceKernelDelayThread(10000);')
edit('pilot70-kernel.h','record(q->fd,"pilot_worker_pass",ok?session:0);','record(q->fd,"stream_sent",p69_sent);record(q->fd,"stream_received",p69_received);record(q->fd,"stream_injected",(uint32_t)p71_plane.edge.peer[0].injected);record(q->fd,"pilot_worker_pass",ok?session:0);')
edit('native-local.h','#include "multi-wire.h"','#include "multi-wire.h"\n#include "../../4b300/capacity.h"')
edit('native-local.h','if(!test_size(len)||!owned','unsigned capacity=tf_capacity(len);if(!capacity||!owned')
edit('native-local.h','(desc,len,4);','(desc,capacity,4);')
edit('native-local.h','if(!io_meta(q,p,len,&o)||o.length||o.segment_span||o.data>UINT32_MAX-len)','if(!io_meta(q,p,capacity,&o)||o.length||o.segment_span||o.data>UINT32_MAX-capacity)')
edit('native-local.h','&h[2],o.data,len,&unsafe','&h[2],o.data,capacity,&unsafe')
edit('native-local.h','if(!io_meta(q,p,len,&now)||!obs_same','if(!io_meta(q,p,capacity,&now)||!obs_same')
edit('native-local.h','wrote=1;for(unsigned i=0;i<len;i++)((volatile uint8_t *)o.data)[i]=frame[i];','wrote=1;if(!tc_write((volatile uint8_t *)o.data,capacity,frame,len)){unsafe=1;goto done;}')
edit('native-local.h','if(!io_meta(q,p,len,&now)||now.data','if(!io_meta(q,p,capacity,&now)||now.data')
edit('native-local.h','for(unsigned i=0;i<len;i++)if(((volatile const uint8_t *)o.data)[i]!=frame[i]){unsafe=1;goto done;}','if(!tc_verify((volatile const uint8_t *)o.data,capacity,frame,len)){unsafe=1;goto done;}')
edit('pilot70-user.h','static uint8_t p71_key[32];','''static uint8_t p71_key[32];
static unsigned stream_sent,stream_received;
static uint64_t stream_due,stream_timeout;
static uint8_t stream_body[1392],stream_reply[1393];
static const unsigned stream_sizes[]={22,39,86,197,485,1392};
static unsigned stream_size(unsigned seq){return stream_sizes[seq%6];}
static void stream_fill(unsigned seq){unsigned z=stream_size(seq);for(unsigned i=0;i<z;i++)stream_body[i]=(uint8_t)(pilot_msg.nonce[i%P69_BODY]^(seq+1)^(i*17u));}
''')
x=g/'pilot70-user.h';t=x.read_text();a=t.index(' TestSin a,b;set_sin(&a,own,P69_LOCAL_PORT)');b=t.index('int vt_fp_ack',a);x.write_text(t[:a]+''' TestSin a;set_sin(&a,own,P69_LOCAL_PORT);if(sceNetSyscallBind(pilot_udp,&a,sizeof a))return -1;
 stream_sent=stream_received=0;stream_due=sceKernelGetSystemTimeWide();stream_timeout=0;return 0;
}
int vt_fp_tick(void){
 if(!pilot_armed||!pilot_epoch()||pilot_udp<0)return -1;
 uint64_t now=sceKernelGetSystemTimeWide();
 if(stream_received==12)return now>=stream_due?1:0;
 if(stream_sent==stream_received){if(now<stream_due)return 0;stream_fill(stream_sent);unsigned z=stream_size(stream_sent);TestSin b;set_sin(&b,pilot_msg.peer,P69_PEER_PORT);SceNetIovec v={stream_body,z};SceNetMsghdr h={0};h.msg_name=&b;h.msg_namelen=sizeof b;h.msg_iov=&v;h.msg_iovlen=1;
  int rc=sceNetSyscallSendmsg(pilot_udp,&h,SCE_NET_MSG_DONTWAIT);if(rc!=(int)z)return -1;stream_sent++;stream_timeout=now+8000000ull;record(pilot_log,"stream_socket_sent",stream_sent);return 0;}
 TestSin src={0};SceNetIovec v={stream_reply,sizeof stream_reply};SceNetMsghdr h={0};h.msg_name=&src;h.msg_namelen=sizeof src;h.msg_iov=&v;h.msg_iovlen=1;
 int n=sceNetSyscallRecvmsg(pilot_udp,&h,SCE_NET_MSG_DONTWAIT);if(n==-35||n==0)return now>=stream_timeout?-1:0;
 unsigned z=stream_size(stream_received);if(n!=(int)z||src.family!=2||src.addr!=__builtin_bswap32(pilot_msg.peer)||src.port!=__builtin_bswap16(P69_PEER_PORT)||memcmp(stream_reply,stream_body,z))return -1;
 stream_received++;record(pilot_log,"stream_socket_received",stream_received);record(pilot_log,"stream_body_bytes",z);stream_due=now+(stream_received==12?5000000ull:1000000ull);return 0;
}
int vt_fp_take(uint8_t *out,unsigned cap){if(!pilot_armed||!pilot_epoch()||!out||cap<P69_LEN)return -1;int rc=pilot_cmd(P69_TAKE);if(rc==EAGAIN)return 0;if(rc||!p69_ip(pilot_msg.ip,pilot_msg.len,&pilot_msg,0))return -1;memcpy(out,pilot_msg.ip,pilot_msg.len);return (int)pilot_msg.len;}
'''+t[b:])
edit('pilot70-user.h','return pilot_cmd_wait(P69_PUT)?-1:0;','int rc=pilot_cmd_wait(P69_PUT);return rc==EAGAIN||rc==EACCES?1:rc?-1:0;')
x=g/'pilot70-user.h';t=x.read_text();a=t.index('  for(unsigned i=0;expected&&');b=t.index('  if(sceNetSyscallClose(pilot_udp))',a);x.write_text(t[:a]+'''  received=expected&&stream_sent==12&&stream_received==12;
'''+t[b:])
edit('CMakeLists.txt','/../release-plane71.a','/../release-stream72.a')
print('BG72_GENERATED')
