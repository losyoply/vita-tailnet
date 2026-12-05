"""Keep shared Wi-Fi retry policy unchanged; distinguish lifecycle events.

No power or process-manager patches, no owner revival, no device writes.
"""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b40a';p=r/'4b40b';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
f=g/'vita-pin.c'
edit(f,'static void event(SceUID pid,int death){','#include "../resident-resume/lifecycle_events.h"\nextern unsigned vt_sleep_event(void);\nstatic LifeEvents lifecycle;\nunsigned vpin_lifecycle(unsigned kind,unsigned field){return lc_read(&lifecycle,kind,field);}\nstatic void event(SceUID pid,unsigned kind){')
edit(f,'if(death)__atomic_store_n(&death_seen,1,__ATOMIC_RELEASE);__atomic_store_n(&exit_seen,1,__ATOMIC_RELEASE);pin_event(&pin,(uint32_t)pid);','''lc_record(&lifecycle,kind,vt_sleep_event(),(uint32_t)(ksceKernelGetSystemTimeWide()/1000u));
 if(kind==LC_KILL||kind==LC_EXIT)__atomic_store_n(&death_seen,1,__ATOMIC_RELEASE);
 if(kind==LC_CREATE||kind==LC_KILL||kind==LC_EXIT){__atomic_store_n(&exit_seen,1,__ATOMIC_RELEASE);pin_event(&pin,(uint32_t)pid);}''')
edit(f,'event(p,0);return 0;}\nstatic int exit_cb','event(p,LC_CREATE);return 0;}\nstatic int exit_cb')
edit(f,'event(p,1);return 0;}\nstatic const SceProcEventHandler handlers={.size=sizeof handlers,.create=create,.exit=exit_cb,.kill=exit_cb};','''event(p,LC_EXIT);return 0;}
static int kill_cb(SceUID p,SceProcEventInvokeParam1 *a,int x){(void)a;(void)x;event(p,LC_KILL);return 0;}
static int stop_cb(SceUID p,int type,SceProcEventInvokeParam1 *a,int x){(void)type;(void)a;(void)x;event(p,LC_STOP);return 0;}
static int start_cb(SceUID p,int type,SceProcEventInvokeParam1 *a,int x){(void)type;(void)a;(void)x;event(p,LC_START);return 0;}
static const SceProcEventHandler handlers={.size=sizeof handlers,.create=create,.exit=exit_cb,.kill=kill_cb,.stop=stop_cb,.start=start_cb};''')
edit(f,'retired=retire_rc=0;__atomic_store_n(&attempted,0,__ATOMIC_RELEASE);','memset(&lifecycle,0,sizeof lifecycle);retired=retire_rc=0;__atomic_store_n(&attempted,0,__ATOMIC_RELEASE);')
# Capture event chronology after handler deregistration; no new syscalls
# and no change to death/pin semantics. Callback timestamps are system ms.
f=g/'kernel.c'
edit(f,'int exited=vpin_exit_observed();int life_rc=vl_retire(),pin_rc=vpin_close();','''int exited=vpin_exit_observed();int life_rc=vl_retire(),pin_rc=vpin_close();
 extern unsigned vpin_lifecycle(unsigned,unsigned);
 if(quiet||!prepared){
  const char *const life_names[5][3]={{"life_create","life_create_wake","life_create_ms"},{"life_kill","life_kill_wake","life_kill_ms"},{"life_exit","life_exit_wake","life_exit_ms"},{"life_stop","life_stop_wake","life_stop_ms"},{"life_start","life_start_wake","life_start_ms"}};
  for(unsigned i=0;i<5;i++)for(unsigned j=0;j<3;j++)(void)cleanup_log(life_names[i][j],vpin_lifecycle(i,j));
 }''')
# Stage 124 records reaching our voluntary exit path; stage 125 shows
# current wake gate just before the durable exit log is written.
edit(p/'entry.c','done:(void)vt_wait_wake_ready();vt_power_stop();if(seq){int saved=save_exit();report(96,(uint32_t)saved);}','done:report(124,(uint32_t)rc);(void)vt_wait_wake_ready();vt_power_stop();if(seq){report(125,(uint32_t)vtWakeGate());int saved=save_exit();report(96,(uint32_t)saved);}')
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b40a','4b40b'))
print('LIFECYCLE_TRACE_GENERATED')
