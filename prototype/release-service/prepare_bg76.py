"""TCP regression trace after BG75's partial handshake. No permission,
MTU, checksum or flow admission change. Use fixed diagnostic reason codes
and counters; never log packet bytes, identity secrets or nonce."""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg76';g.mkdir(exist_ok=True)
for f in (p/'generated-bg75').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-75.txt','-76.txt'),('VT75-','VT76-'),('0x75,','0x76,'),('vt_attach_bg75.skprx','vt_attach_bg76.skprx'),('vt_event_bg75.suprx','vt_event_bg76.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('pilot70-user.h','int vt_fp_take(uint8_t *out,unsigned cap)', 'void vt_fp_error(unsigned code){record(pilot_log,"stream_rust_error",code);}\nint vt_fp_take(uint8_t *out,unsigned cap)')
edit('pilot70-user.h','if(rc||!p69_ip(pilot_msg.ip,pilot_msg.len,&pilot_msg,0))return -1;','if(rc||!p69_ip(pilot_msg.ip,pilot_msg.len,&pilot_msg,0)){record(pilot_log,"stream_take_error",rc);record(pilot_log,"stream_take_length",pilot_msg.len);return -1;}')
edit('pilot70-user.h','return pilot_cmd_wait(P71_ACK)?-1:0;','int rc=pilot_cmd_wait(P71_ACK);if(rc)record(pilot_log,"stream_ack_error",rc);return rc?-1:0;')
edit('pilot70-user.h','int rc=pilot_cmd_wait(P69_PUT);return rc==EAGAIN||rc==EACCES?1:rc?-1:0;','int rc=pilot_cmd_wait(P69_PUT);if(rc)record(pilot_log,"stream_put_error",rc);return rc==EAGAIN||rc==EACCES?1:rc?-1:0;')
edit('pilot70-kernel.h','record(q->fd,"stream_sent",p69_sent);','''record(q->fd,"stream_edge_fault",p71_plane.edge.fault);record(q->fd,"stream_reject_reason",p71_plane.edge.reject_reason);record(q->fd,"stream_reject_length",p71_plane.edge.reject_length);record(q->fd,"stream_rejected",(uint32_t)p71_plane.edge.rejected);record(q->fd,"stream_policy_drops",(uint32_t)p71_plane.edge.policy_drops);record(q->fd,"stream_offered",(uint32_t)p71_plane.edge.peer[0].offered);record(q->fd,"stream_sent",p69_sent);''')
edit('CMakeLists.txt','/../release-stream72.a','/../release-trace76.a')
print('BG76_GENERATED: TCP error telemetry, no policy relaxation')
