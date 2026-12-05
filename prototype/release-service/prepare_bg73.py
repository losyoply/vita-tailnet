"""MTU compatibility candidate, independently derived from BG72.
M4's verified Tailnet utun MTU is 1280; BG72 failed at IP length 1420
after M4 echoed it. Fragmentation is suspected, not packet-capture proven.
Advertise 1280 on the new virtual descriptor and require exact readback
before adding any alias/route. Never modify WLAN MTU or accept fragments.
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg73';g.mkdir(exist_ok=True)
for f in (p/'generated-bg72').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-72.txt','-73.txt'),('VT72-','VT73-'),('0x72,','0x73,'),('vt_attach_bg72.skprx','vt_attach_bg73.skprx'),('vt_event_bg72.suprx','vt_event_bg73.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
# Only the new descriptor/identity contract changes. Retain all prior
# allocator capacity proof and its fixed, already-tested allocation sizes.
for f in ('attach.c','index-list.h','final-identity.h','test_final_identity.c','test_list_index.c'):
    x=g/f;x.write_text(x.read_text().replace('1500','1280'))
(g/'wake_identity.h').write_text((p/'wake_identity.h').read_text().replace('1500','1280'))
edit('local-launcher.h','#include "../wake_identity.h"','#include "wake_identity.h"')
edit('multi-wire.h','sizes[]={64,128,256,512,1024,1434}','sizes[]={64,128,256,512,1024,1294}')
edit('multi-wire.h','n==1024||n==1434','n==1024||n==1294')
edit('pilot70-user.h','stream_sizes[]={22,39,86,197,485,1392}','stream_sizes[]={22,39,86,197,485,1252}')
edit('pilot70-wire.h','n>=28&&n<=P69_LEN','n>=28&&n<=1280')
edit('pilot70-user.h','int vt_fp_put(const uint8_t *in,unsigned n){if(!pilot_armed||!pilot_epoch()||!p69_ip(in,n,&pilot_msg,1))return -1;','''int vt_fp_put(const uint8_t *in,unsigned n){if(!pilot_armed||!pilot_epoch())return -1;
 if(!p69_ip(in,n,&pilot_msg,1)){if(in&&n>=20&&in[0]==0x45&&(p69_u16(in+6)&0x3fffu))record(pilot_log,"stream_rx_fragment_dropped",1);else if(n>1280)record(pilot_log,"stream_rx_oversize_dropped",n);else record(pilot_log,"stream_rx_invalid_dropped",1);return 1;}''')
print('BG73_GENERATED: descriptor MTU 1280, strict identity readback, UDP maximum 1252')
