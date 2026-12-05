"""BG79 established two live direct paths, but destroying the receive
socket on local send-path switch lost the replies. BG80 retains both
authenticated receive paths while preferring DERP for outgoing data.
This is a controlled asymmetric-path transition, not underlay loss."""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg80';g.mkdir(exist_ok=True)
for f in (p/'generated-bg79').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-79.txt','-80.txt'),('VT79-','VT80-'),('0x79,','0x80,'),('vt_attach_bg79.skprx','vt_attach_bg80.skprx'),('vt_event_bg79.suprx','vt_event_bg80.suprx'),('/../release-direct79.a','/../release-dual80.a')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
print('BG80_GENERATED: retain both authenticated RX paths on TX preference change')
