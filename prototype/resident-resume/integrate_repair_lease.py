"""Integrate the retained network-plane repair lease; build only."""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b40c';p=r/'4b40d';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
shutil.copy2(r/'resident-resume/retained_handshake.inc',p/'kernel_probe.inc')
# Use a separate explicit callback, not a tick or the old transport probe.
edit(p/'entry.h','DE_ABI=0x5654443a','DE_ABI=0x5654443b')
edit(p/'entry.h','void (*observe)(unsigned);','void (*observe)(unsigned);int (*resume)(uint32_t);')
edit(p/'helper.c','int module_start(SceSize n,const void *p){','''#include "../resident-resume/retain_repair.h"
extern int vtResumeProbeIo(uint32_t),vtResumeProbeDone(uint32_t,unsigned,unsigned);
extern unsigned da_resume_retained(DAVita *,uint32_t,int (*)(uint32_t));
static int authorized(uint32_t w){return vtResumeProbeIo(w)==0;}
static int resume(uint32_t w){
 unsigned rc=RP_FAILED;
 if(authorized(w)&&started&&!stopping&&!failed&&pump_init&&pump.state==2){
  for(unsigned i=0;i<20;i++){
   rc=da_resume_retained(&alias,(uint32_t)w,authorized);if(rc!=RP_WAIT)break;
   sceKernelDelayThread(50000);
  }
 }
 (void)vtResumeProbeDone(w,rc,0);
 return (int)rc;
}
int module_start(SceSize n,const void *p){''')
edit(p/'helper.c','||!e->observe)return -1;','||!e->observe||e->resume)return -1;')
edit(p/'helper.c','e->drain=drain;return','e->drain=drain;e->resume=resume;return')
edit(p/'entry.c','static int probe_session_wake=-1,probe_attempted_wake=-1;','static int probe_session_wake=-1,probe_attempted_wake=-1;')
edit(p/'entry.c','unsigned vt_session_power_changed(void){','''/* Main thread supplies the same validated scratch for kernel readback. */
int vt_session_network_verified(void){
 int r=probe_session_wake;probe_session_wake=-1;if(r<0)return 0;
 for(unsigned i=0;i<30&&vtWakeGate()==r;i++){
  int rc=vtResumeProbe(resume_scratch,sizeof resume_scratch);
  if(rc==1)return 1;
  if(rc!=EAGAIN)return 0;
  sceKernelDelayThread(100000);
 }
 return 0;
}
int vt_session_probe_event(void){return probe_session_wake;}
unsigned vt_session_power_changed(void){''')
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b40c','4b40d'))
print('RETAINED_REPAIR_HANDSHAKE_GENERATED')
