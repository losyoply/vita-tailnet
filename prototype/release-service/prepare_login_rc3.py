"""Generate a separate RC3 child from accepted BG94 source, without editing BG94."""
from pathlib import Path
import shutil
root=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
src=root/'generated-bg94'; out=root/'generated-bg94-login-rc3'; out.mkdir(exist_ok=True)
for f in src.iterdir():
    if f.is_file(): shutil.copyfile(f,out/f.name)
def edit(name,old,new):
    p=out/name;s=p.read_text();assert s.count(old)==1,(name,old);p.write_text(s.replace(old,new))
edit('CMakeLists.txt','add_executable(vt_attach_launcher launcher.c','add_executable(vt_attach_launcher launcher.c')
edit('CMakeLists.txt','option(VT_BG93_FAULT_TEST','target_compile_definitions(vt_attach_launcher PRIVATE VT_LOGIN_ENROLLMENT=1)\noption(VT_BG93_FAULT_TEST')
edit('CMakeLists.txt','release-resident87.a','release-login-rc3.a')
edit('launcher.c','int main(void){','#include "../../release-service/login-controller.h"\n\nint main(void){')
edit('launcher.c','int gate=vtWakeGate(),ticket=-1,rc=1;', 'vlc_log("login_child_main",1);int gate=vtWakeGate(),ticket=-1,rc=1;')
edit('launcher.c','if(gate>=0){ticket=vtBackgroundHandoff(3,0);if(ticket>0){supervisor=(BG66){.shell_epoch=gate,.session=1};if(vt_io_generation(gate)&&_vita_net_init()==0)rc=fixture();}}','vlc_log("login_child_wake",gate);if(gate>=0){ticket=vtBackgroundHandoff(3,0);vlc_log("login_child_claim",ticket>0?0:ticket);if(ticket>0){supervisor=(BG66){.shell_epoch=gate,.session=1};int io=vt_io_generation(gate);vlc_log("login_child_io",io);if(io){int net=_vita_net_init();vlc_log("login_child_net_init",net);if(net==0){int login=vlc_run((unsigned)ticket,gate);if(login==VL_RUN_PROMOTE)rc=fixture();else if(login==VL_RUN_UNCERTAIN){/* No unproved owner release or forced termination. */for(;;)sceKernelDelayThread(1000000);}else rc=0;}}}}')
print('RC3_CHILD_GENERATED')
# Preserve accepted recovery semantics and add only numeric stage evidence.
edit('managed91-wake.h','unsigned mutating=0;','unsigned mutating=0,checkpoint=0;')
edit('managed91-wake.h','mutating=0;\n if(resume_abort','mutating=0;checkpoint=1;\n if(resume_abort')
edit('managed91-wake.h','if(wake<0||!w82_gate','record(fd,"recovery_native_previous",supervisor.native_epoch);record(fd,"recovery_shell_previous",supervisor.shell_epoch);record(fd,"recovery_native_candidate",wake);record(fd,"recovery_shell_candidate",gate);checkpoint=2;\n if(wake<0||!w82_gate')
edit('managed91-wake.h','if(!m90_wait_stage(1)||!pilot_epoch())goto fail;','checkpoint=3;if(!m90_wait_stage(1)||!pilot_epoch())goto fail;checkpoint=4;')
edit('managed91-wake.h','if(!drained||!pilot_epoch())goto fail;','if(!drained||!pilot_epoch()){goto fail;}\n checkpoint=5;')
edit('managed91-wake.h','s=sceNetSyscallSocket("vt90_wake"','checkpoint=6;s=sceNetSyscallSocket("vt90_wake"')
edit('managed91-wake.h','uint32_t wf=0,fl=0;','checkpoint=7;uint32_t wf=0,fl=0;')
edit('managed91-wake.h','if(!pilot_epoch()||!marker(fd,rearm,REARM_VALUE))goto fail;','checkpoint=8;if(!pilot_epoch()||!marker(fd,rearm,REARM_VALUE))goto fail;checkpoint=9;')
edit('managed91-wake.h','if(!m90_wait_stage(2)||!pilot_epoch())goto fail;','if(!m90_wait_stage(2)||!pilot_epoch()){goto fail;}\n checkpoint=10;')
edit('managed91-wake.h','if(active){\n  M89Wait','checkpoint=11;if(active){\n  M89Wait')
edit('managed91-wake.h','mutating=1;if(fr_recover_park','checkpoint=12;mutating=1;if(fr_recover_park')
edit('managed91-wake.h','mutating=1;supervisor.parked=1;','checkpoint=13;mutating=1;supervisor.parked=1;')
edit('managed91-wake.h','if(!m90_same_epoch()||!marker(fd,resume,RESUME_VALUE))goto fail;','checkpoint=14;if(!m90_same_epoch()||!marker(fd,resume,RESUME_VALUE))goto fail;checkpoint=15;')
edit('managed91-wake.h','record(fd,"active_recovery_failed",retiring);','record(fd,"recovery_failed_checkpoint",checkpoint);record(fd,"recovery_native_now",nap.event?nap.event():-1);record(fd,"recovery_shell_now",vtWakeGate());{extern void vt93_recovery_snapshot(void);vt93_recovery_snapshot();}record(fd,"active_recovery_failed",retiring);')
