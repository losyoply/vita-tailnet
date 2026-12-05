"""Multi-lane BG77 regression, no edits to successful BG77 artifacts.
Two real chosen peers for the fixture; one-to-five lane plan ABI.
Still a bounded initial-epoch test, NOT continuous sleep acceptance.
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg78';g.mkdir(exist_ok=True)
for f in (p/'generated-bg77').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-77.txt','-78.txt'),('VT77-','VT78-'),('0x77,','0x78,'),('vt_attach_bg77.skprx','vt_attach_bg78.skprx'),('vt_event_bg77.suprx','vt_event_bg78.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('pilot70-wire.h','&&a->peer==b->peer&&!memcmp(a->nonce,b->nonce,P69_BODY)&&!memcmp(a->key,b->key,32)','&&!memcmp(a->nonce,b->nonce,P69_BODY)')
edit('pilot70-kernel.h','static PCPeer p71_peer;','''#include "../../release-service/multi78-wire.h"
static Multi78Plan m78_plan;
static unsigned m78_sent[ME_N],m78_received[ME_N];
static int m78_ready(void){for(unsigned i=0;i<m78_plan.plan.network.count;i++)if(m78_sent[i]<4||m78_received[i]<4||p71_plane.edge.peer[i].injected<4)return 0;return m78_plan.plan.network.count>0;}''')
edit('pilot70-kernel.h','!p69_start_valid(&m)||','m.peer||!m.len||m.len>sizeof m.ip||')
edit('pilot70-kernel.h','p69_pid=pid;p69_plan=m;p69_state=1;','if(!m78_decode(&m78_plan,m.ip,m.len)||m.own!=m78_plan.plan.network.own||memcmp(m.nonce,m78_plan.plan.network.nonce,16)){rc=EINVAL;goto unlock;}p69_pid=pid;p69_plan=m;p69_state=1;')
edit('pilot70-kernel.h',' RSTicket t=p71_ticket();RSNetwork n=p71_network();',' unsigned lane=m.peer;if(!m78_lane(&m78_plan,lane,m.key)){rc=EACCES;goto unlock;}unsigned bit=1u<<lane;RSTicket t=p71_ticket();RSNetwork n=p71_network();')
edit('pilot70-kernel.h','if(p69_out){rc=EACCES;goto unlock;}size_t z=0;rc=pc_send(&p71_plane.channel,t,n,0,m.key,','if(p69_out&bit){rc=EBUSY;goto unlock;}size_t z=0;rc=pc_send(&p71_plane.channel,t,n,lane,m.key,')
edit('pilot70-kernel.h','if(rc)goto unlock;\n  if(!p69_ip(p71_scratch,z,&p69_plan,0))','if(rc){if(rc==EACCES)rc=EAGAIN;goto unlock;}\n  if(!m78_packet(&m78_plan,lane,p71_scratch,z,0))')
edit('pilot70-kernel.h','pc_sent(&p71_plane.channel,t,n,0,m.key,PC_DROP','pc_sent(&p71_plane.channel,t,n,lane,m.key,PC_DROP')
edit('pilot70-kernel.h','pc_sent(&p71_plane.channel,t,n,0,m.key,PC_RETRY','pc_sent(&p71_plane.channel,t,n,lane,m.key,PC_RETRY')
edit('pilot70-kernel.h','p69_out=1;rc=0;','p69_out|=bit;rc=0;')
edit('pilot70-kernel.h','if(!p69_out){rc=EINVAL;goto unlock;}rc=pc_sent(&p71_plane.channel,t,n,0,m.key,PC_SENT,p71_now());if(!rc){p69_out=0;p69_sent++;}','if(!(p69_out&bit)){rc=EINVAL;goto unlock;}rc=pc_sent(&p71_plane.channel,t,n,lane,m.key,PC_SENT,p71_now());if(!rc){p69_out&=~bit;p69_sent++;m78_sent[lane]++;}')
edit('pilot70-kernel.h','if(!p69_ip(m.ip,m.len,&p69_plan,1)){rc=EINVAL;goto unlock;}rc=pc_receive(&p71_plane.channel,t,n,0,m.key,m.ip,m.len,p71_now());if(!rc)p69_received++;','if(!m78_packet(&m78_plan,lane,m.ip,m.len,1)){rc=EACCES;goto unlock;}rc=pc_receive(&p71_plane.channel,t,n,lane,m.key,m.ip,m.len,p71_now());if(!rc){p69_received++;m78_received[lane]++;}')
edit('pilot70-kernel.h','memset(&p71_peer,0,sizeof p71_peer);p71_peer.ip=p69_plan.peer;memcpy(p71_peer.key,p69_plan.key,32);p69_state=2;if(dp_open(&p71_plane,p71_ticket(),p69_plan.own,q->mac,&p71_peer,1,','memset(m78_sent,0,sizeof m78_sent);memset(m78_received,0,sizeof m78_received);p69_state=2;if(dp_open(&p71_plane,p71_ticket(),p69_plan.own,q->mac,m78_plan.peers,m78_plan.plan.network.count,')
edit('pilot70-kernel.h','p69_sent>=12&&p69_received>=12&&p71_plane.edge.peer[0].injected>=12','m78_ready()')
edit('pilot70-kernel.h','record(q->fd,"stream_sent",p69_sent);','for(unsigned j=0;j<m78_plan.plan.network.count;j++){record(q->fd,"multi_lane_sent",(j+1)*256+m78_sent[j]);record(q->fd,"multi_lane_received",(j+1)*256+m78_received[j]);record(q->fd,"multi_lane_injected",(j+1)*256+(uint32_t)p71_plane.edge.peer[j].injected);}record(q->fd,"stream_sent",p69_sent);')
(g/'pilot70-user.h').write_text('#include "../../release-service/multi78-user.h"\n')
# Marker values record actual selected count and handshake proof. A
# different Rust feature retains old success behavior unchanged.
x=g/'fresh_peer78.h';t=(p/'fresh_peer68.h').read_text();t=t.replace('if(peer_match(p,n,"BG_WIRE_ECHO"))peer_echoes++;','if(peer_match(p,n,"BG_MULTI_DATA_PASS"))peer_echoes++;');t=t.replace('peer_handshakes!=1||peer_echoes!=2','peer_handshakes!=2||peer_echoes!=1');x.write_text(t)
edit('launcher.c','#include "../fresh_peer68.h"','#include "fresh_peer78.h"')
edit('CMakeLists.txt','/../release-fair77.a','/../release-multi78.a')
print('BG78_GENERATED: multi-peer native plan and exact lane checks')
