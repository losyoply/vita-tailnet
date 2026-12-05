"""BG92 experimental watchdog, preserving BG91 and its installed binaries."""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg92';g.mkdir(exist_ok=True)
for f in (p/'generated-bg91').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-91.txt','-92.txt'),('VT91-','VT92-'),('0x91,','0x92,'),('vt_attach_bg91.skprx','vt_attach_bg92.skprx'),('vt_event_bg91.suprx','vt_event_bg92.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('launcher.c','#include "fresh_peer78.h"','#include "../../release-service/managed92-vita.h"\n#include "fresh_peer78.h"')
edit('fresh_peer78.h','peer_auth=peer_relay=peer_handshakes=peer_echoes=0;peer_active=1;','if(!w92_start(session,peer_gate)){record(fd,"watchdog_start_failed",session);return 0;}\n peer_auth=peer_relay=peer_handshakes=peer_echoes=0;peer_active=1;')
edit('fresh_peer78.h','int rc=vt_bg_fresh_peer_session(),live=vt_fresh_peer_live();peer_active=0;','int rc=vt_bg_fresh_peer_session(),live=vt_fresh_peer_live();unsigned cancelled=vt92_cancelled();w92_stop(session);peer_active=0;\n if(cancelled)record(fd,"watchdog_cancel_returned",session);')
edit('pilot70-user.h','#define VT_MANAGED89 1','#define VT_MANAGED89 1\n#define VT_MANAGED92 1')
edit('io_wrap.c','extern void vt90_checkpoint(void);','extern void vt90_checkpoint(void);\nextern int vt92_cancelled(void);')
edit('io_wrap.c','if(d==IO_ALLOW)return 1;','if(d==IO_ALLOW)return cleanup||!vt92_cancelled();')
edit('pilot70-kernel.h','if(!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())){p69_leave();break;}','if(!m86_live(&p86_lease,ksceKernelGetSystemTimeWide())){p69_leave();record(q->fd,"managed_watchdog_expired",session);break;}')
print('BG92_GENERATED: independent cooperative cancellation observer; hard syscall abort not enabled')
