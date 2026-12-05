"""BG78 multi-peer transport + direct path discovery and deliberate
path retirement. Preserve previous artifacts. First 2 fixture replies
per peer before switch; remaining 2 require DERP. No fake path proof."""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg79';g.mkdir(exist_ok=True)
for f in (p/'generated-bg78').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-78.txt','-79.txt'),('VT78-','VT79-'),('0x78,','0x79,'),('vt_attach_bg78.skprx','vt_attach_bg79.skprx'),('vt_event_bg78.suprx','vt_event_bg79.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
x=g/'CMakeLists.txt';x.write_text(x.read_text().replace('/../release-multi78.a','/../release-direct79.a'))
t=(p.parent/'release-service/multi78-user.h').read_text();t=t.replace('#include "multi78-wire.h"','#include "../../release-service/multi78-wire.h"').replace('#include "../native-sleep-isolated/forward-route.h"','#include "../forward-route.h"').replace('#include "../4b31a/mask-read.h"','#include "../../4b31a/mask-read.h"')
t=t.replace('static M78Fixture multi_fixture[ME_N];','static M78Fixture multi_fixture[ME_N];\nstatic int direct_switched;\nint vt_fp_direct_phase(void){if(direct_switched)return 0;for(unsigned i=0;i<multi_plan.plan.network.count;i++)if(multi_fixture[i].received<2)return 0;return 1;}\nvoid vt_fp_direct_switch(void){direct_switched=1;record(pilot_log,"direct_fixture_switch",1);}\nvoid vt_fp_direct_report(unsigned lane,unsigned metric,unsigned count){record(pilot_log,"direct_path_count",((lane+1)<<24)|(metric<<16)|(count&65535));}')
t=t.replace('if(f->sent==f->received){if(now<f->due)continue;','if(f->sent==f->received){if((f->sent==2&&!direct_switched)||now<f->due)continue;')
(g/'pilot70-user.h').write_text(t)
print('BG79_GENERATED: authenticated direct path and controlled DERP fallback')
