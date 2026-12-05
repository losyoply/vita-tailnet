"""BG91: retry interrupted recovery before mutation; retain BG90 inputs."""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg91';g.mkdir(exist_ok=True)
for f in (p/'generated-bg90').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-90.txt','-91.txt'),('VT90-','VT91-'),('0x90,','0x91,'),('vt_attach_bg90.skprx','vt_attach_bg91.skprx'),('vt_event_bg90.suprx','vt_event_bg91.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('pilot70-kernel.h','#include "../../release-service/managed90-lifecycle.h"','#include "../../release-service/managed90-lifecycle.h"\n#include "../../release-service/managed91-policy.h"')
edit('native-local.h','''   while(!marker_present(STOP_GATE,STOP_VALUE)){uint32_t e=np_kernel_event();if(np_real_wake(prior,e)){wake=e;break;}ksceKernelDelayThread(100000);}''','''   uint32_t last=prior;
   for(;;){
   wake=0;__atomic_store_n(&p90_wake_stage,0,__ATOMIC_RELEASE);
   while(!marker_present(STOP_GATE,STOP_VALUE)){uint32_t e=np_kernel_event();if(m91_new_candidate(prior,last,e)){wake=e;break;}ksceKernelDelayThread(100000);}
   last=wake;''')
edit('native-local.h','''   if(np_kernel_event()!=wake||!marker_present(rearm,REARM_VALUE)||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||p81_unsafe)break;''','''   if(np_kernel_event()!=wake&&!p81_unsafe)continue;
   if(!marker_present(rearm,REARM_VALUE)||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||p81_unsafe)goto done;''')
edit('native-local.h','''   if(!wake||!w82_gate(rearm,REARM_GATE,wake)||!w82_gate(resume,RESUME_GATE,wake)||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||desc[D_RX]!=rx||desc[D_DEQ]!=deq)break;''','''   if(!wake||!w82_gate(rearm,REARM_GATE,wake)||!w82_gate(resume,RESUME_GATE,wake)||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||desc[D_RX]!=rx||desc[D_DEQ]!=deq)goto done;''')
edit('native-local.h','''   if(!owned(cont,a,f,mac))break;\n   int link=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);\n   if(!record(fd,"wake_link_rc",link)||link)break;''','''   if(!owned(cont,a,f,mac)){if(np_kernel_event()!=wake&&!p81_unsafe)continue;goto done;}
   int link=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);
   if(!record(fd,"wake_link_rc",link)||link)goto done;''')
edit('native-local.h','''   if(!marker_present(resume,RESUME_VALUE)||!np_kernel_io())break;\n   session=retiring+1;''','''   if(np_kernel_event()!=wake&&!p81_unsafe)continue;
   if(!marker_present(resume,RESUME_VALUE)||!np_kernel_io()||p81_unsafe)goto done;
   session=retiring+1;break;
   }''')
# Separate BG91 header (don't modify BG90 source).
x=p.parent/'release-service'/'managed90-wake.h';t=x.read_text()
a='static int m90_wake(SceUID fd,int *control,int original_n,unsigned idx,unsigned wi){'
assert t.count(a)==1
t=t.replace(a,a+'\n unsigned mutating=0;\nretry_wake:\n mutating=0;')
a='if(fr_recover_park(&pilot_route,pilot_token)||!pilot_epoch()||!pilot_del(ip,mask)||!pilot_add(LOCAL_IP,TEST_MASK,TEST_NET+3))goto fail;'
assert t.count(a)==1
t=t.replace(a,'mutating=1;'+a+'\n  pilot_changed=0;pilot_attempted=0;mutating=0;')
# Once committed, a different epoch must not be retried with the old
# supervisor ticket. Keep the strict fault boundary for that narrow window.
a='supervisor.parked=1;'
assert t.count(a)==1
t=t.replace(a,'mutating=1;'+a)
a='fail:\n record(fd,"active_recovery_failed",retiring);'
assert t.count(a)==1
t=t.replace(a,'''fail:
 if(wake>=0&&m91_interrupted((uint32_t)wake,nap.event?nap.event():-1,mutating,vtBackgroundShouldStop()==1)==M91_RETRY_WAKE){
  p81_cleanup=0;record(fd,"wake_superseded",wake);goto retry_wake;
 }
 record(fd,"active_recovery_failed",retiring);''')
# Keep the generated header in the version directory, reproducible.
(g/'managed91-wake.h').write_text(t)
edit('pilot70-user.h','#include "../../release-service/managed90-wake.h"','#include "../../release-service/managed91-policy.h"\n#include "managed91-wake.h"')
print('BG91_GENERATED: repeated wake before route mutation')
