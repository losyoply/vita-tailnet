"""Real TCP acceptance through BG74's validated variable-length data plane.
Use same Rust stream archive and MTU, separate immutable diagnostic variant.
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg75';g.mkdir(exist_ok=True)
for f in (p/'generated-bg74').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-74.txt','-75.txt'),('VT74-','VT75-'),('0x74,','0x75,'),('vt_attach_bg74.skprx','vt_attach_bg75.skprx'),('vt_event_bg74.suprx','vt_event_bg75.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
x=g/'pilot70-user.h';t=x.read_text();a=t.index('static unsigned stream_sent');b=t.index('int vt_fp_peer',a);t=t[:a]+t[b:];a=t.index('int vt_fp_start');t=t[:a]+'#include "../../release-service/tcp75-fixture.h"\n'+t[a:];a=t.index(' pilot_udp=sceNetSyscallSocket');b=t.index('int vt_fp_take',a);t=t[:a]+' return tcp75_start();\n}\n'+t[b:];t=t.replace('expected&&stream_sent==12&&stream_received==12','expected&&tcp75_phase==4&&tcp75_shutdown&&tcp75_tx==TCP75_BYTES&&tcp75_rx==TCP75_BYTES');x.write_text(t)
x=g/'local-launcher.h';t=x.read_text().replace('static char io_log[524288];','static char io_log[1048576];');x.write_text(t)
print('BG75_GENERATED: native TCP 16 KiB byte-exact echo and half-close/EOF')
