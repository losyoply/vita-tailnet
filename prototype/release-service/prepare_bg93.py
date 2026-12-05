"""Separate experimental BG93, never overwrite BG91/92 builds."""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg93';g.mkdir(exist_ok=True)
for f in (p/'generated-bg92').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-92.txt','-93.txt'),('VT92-','VT93-'),('0x92,','0x93,'),('vt_attach_bg92.skprx','vt_attach_bg93.skprx'),('vt_event_bg92.suprx','vt_event_bg93.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
(g/'io_wrap.c').write_text('#include "../../release-service/managed93-io.h"\n')
edit('launcher.c','#include "../../release-service/managed92-vita.h"','#include "../../release-service/managed93-vita.h"')
edit('CMakeLists.txt','target_include_directories(vt_attach_launcher PRIVATE','option(VT_BG93_FAULT_TEST "Enable explicit one-shot local fault injection" OFF)\nif(VT_BG93_FAULT_TEST)\n target_compile_definitions(vt_attach_launcher PRIVATE VT_BG93_FAULT_TEST=1)\nendif()\ntarget_include_directories(vt_attach_launcher PRIVATE')
print('BG93_GENERATED')
