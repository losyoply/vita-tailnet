"""Build a read-only integration candidate; do not deploy automatically.

The old retirement path remains the only path allowed to resume traffic.
Capture active native and route evidence before retirement, with one
generation-bound child handshake. No live generation renewal yet.
"""
from pathlib import Path
import shutil
p=Path(__file__).resolve().parent
base=p.parent/'4b405';new=p.parent/'4b407';g=new/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (base/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in base.iterdir():
    if f.is_file() and (f.suffix=='.h' or f.name in ('wake_kernel.c','kernel.yml','reporter.c','reporter.yml')):shutil.copy2(f,new/f.name)
def replace(path,a,b):
    s=path.read_text();assert s.count(a)==1,(path,a);path.write_text(s.replace(a,b))
replace(g/'native.c','unsigned vn_resident_fault(void){', '#include "../resident-resume/native_probe.inc"\nunsigned vn_resident_fault(void){')
replace(g/'kernel.c','static int run(SceSize n,void *arg){','#include "../resident-resume/kernel_probe.inc"\nstatic int run(SceSize n,void *arg){')
replace(g/'kernel.c','   sleep_event=vt_sleep_event();\n   sleep_seen=sr_candidate','   sleep_event=vt_sleep_event();\n   if(announced&&!draining&&!get(&ui_stop_epoch)&&get(&command)==DC_ARM)resume_probe(sleep_event);\n   sleep_event=vt_sleep_event();\n   sleep_seen=sr_candidate')
replace(new/'kernel.yml','        - vtDynamicHeartbeat\n','        - vtDynamicHeartbeat\n        - vtResumeProbe\n        - vtResumeProbeIo\n        - vtResumeProbeDone\n')
for name in ('build-arm.sh','link-arm.sh'):
    s=(base/name).read_text().replace('4b405','4b407')
    if name=='link-arm.sh':
        s=s.replace('arm-vita-eabi-gcc -nostdlib -nostartfiles','arm-vita-eabi-gcc -std=gnu11 -Wall -Wextra -Werror -O2 -ffreestanding -c prototype/resident-resume/resume_plan.c -o "$o/resume_plan.o"\narm-vita-eabi-gcc -nostdlib -nostartfiles',1).replace('"$o/kernel.o" "$o/wake_kernel.o"','"$o/kernel.o" "$o/resume_plan.o" "$o/wake_kernel.o"',1)
    (new/name).write_text(s)
child=p.parent/'4b3fc'
for name in ('thread_epoch.h','io_admission.h','io_wrap.c','power_watch.c','resume_gate.h','retry_wait.h','backoff.h','audit_export.c','thread_wrap.c'):
    shutil.copy2(child/name,new/name)
replace(new/'thread_wrap.c','int vt_thread_known(void){', '''int vt_thread_is_main(void){lock();int ok=model.main_id>0&&model.main_id==sceKernelGetThreadId();unlock();return ok;}
int vt_thread_known(void){''')
s=(child/'entry.c').read_text()
a='unsigned vt_session_wake_changed(void){int r=vt_wait_wake_ready();return r<0||r!=session_wake;}'
b='''/* Acknowledge the kernel's read-only pre-retirement probe. Never
 * advance generation or authorize network I/O in this shadow build. */
extern int vtResumeProbe(void *,uint32_t);
static uint8_t resume_scratch[1024] __attribute__((aligned(4)));
static int probe_session_wake=-1;
unsigned vt_session_wake_changed(void){
 int r=vt_wait_wake_ready();
 if(r<0||r==session_wake)return r<0;
 for(unsigned i=0;i<140;i++){
  if(vtWakeGate()!=r)break;
  int rc=vtResumeProbe(resume_scratch,sizeof resume_scratch);
  if(!rc){probe_session_wake=r;return 2;} /* Native and route checks completed. */
  if(rc!=EAGAIN)break;
  if(vtBackgroundShouldStop())break;
  sceKernelDelayThread(100000);
 }
 return 1; /* Preserve existing retirement until actual commit is wired. */
}
extern int vtResumeProbeDone(uint32_t,unsigned,unsigned);
int vt_session_probe_done(unsigned checked,unsigned healthy){
 int r=probe_session_wake;probe_session_wake=-1;
 return r<0||vtWakeGate()!=r?-ESTALE:vtResumeProbeDone((uint32_t)r,checked,healthy);
}'''
assert s.count(a)==1
(new/'entry.c').write_text(s.replace(a,b))
replace(new/'io_wrap.c','  if(d==IO_ALLOW)return 1;', '''  if(d==IO_ALLOW)return 1;
  /* Kernel-authorized, time-bounded same-owner transport observation.
   * vt_thread_known above still rejects any unregistered thread. */
  extern int vtResumeProbeIo(uint32_t);
  extern int vt_thread_is_main(void);
  if(g>=0&&!cleanup){
   int rc=vtResumeProbeIo((uint32_t)g);
   if(!rc)return 1;
   /* Existing transport workers can wait, but the main thread must reach
    * the explicit probe handshake. No indefinite post-wake wait. */
   if(rc==-EAGAIN&&!vt_thread_is_main()&&probe_waits++<150){sceKernelDelayThread(100000);continue;}
  }''')
replace(new/'io_wrap.c','static int permit(int cleanup){','static int permit(int cleanup){\n unsigned probe_waits=0;')
s=(child/'relink-child.sh').read_text().replace('p=prototype/4b3fc','p=prototype/4b407').replace('prototype/4b3fb/build/stubs/libVitaTailnetResidentDiag_stub.a','$b/stubs/libVitaTailnetResidentDiag_stub.a').replace('archive=prototype/4b3f9/build/bg-native-data-fast.a','archive=$b/bg-resident-resume-probe.a')
s=s.replace('-Wl,-q -Wl,-z,nocopyreloc','-Wl,-q -Wl,-z,nocopyreloc -Wl,--defsym=__sce_headroom=0x1000')
(new/'relink-child.sh').write_text(s)
print('READ_ONLY_WAKE_PROBE_GENERATED')
