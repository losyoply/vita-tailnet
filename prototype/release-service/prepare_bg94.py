"""Repeatable second fault experiment, new attach paths preserve BG93 evidence."""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg94';g.mkdir(exist_ok=True)
for f in (p/'generated-bg93').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-93.txt','-94.txt'),('VT93-','VT94-'),('0x93,','0x94,'),('vt_attach_bg93.skprx','vt_attach_bg94.skprx'),('vt_event_bg93.suprx','vt_event_bg94.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
print('BG94_GENERATED: corrected fault hook uses existing loader fd; original BG93 logs retained')
