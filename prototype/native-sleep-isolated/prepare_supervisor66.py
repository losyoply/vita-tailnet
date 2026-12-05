"""Standalone BG66 fixture: 65 native driver, three fresh UDP sessions.
No Tailnet data-owner claim, no heartbeat, no Rust, no M4 ready marker.
Uses existing authenticated Shell wake gate and launch reservation only.
Outputs separate binaries, never installs or touches the device.
"""
from pathlib import Path
import shutil
p=Path(__file__).resolve().parent; src=p/'generated-id65'; g=p/'generated-bg66';g.mkdir(exist_ok=True)
for f in src.iterdir():
    if f.is_file():
        s=f.read_text()
        for a,b in [('-65.txt','-66.txt'),('VT65-','VT66-'),('0x65,','0x66,'),('VTDI00041','VTBG00003'),('vt_attach.skprx','vt_attach_bg66.skprx'),('vt_event.suprx','vt_event_bg66.suprx')]:s=s.replace(a,b)
        (g/f.name).write_text(s)
def edit(f,old,new):
    x=g/f;s=x.read_text();assert s.count(old)==1,(f,old,s.count(old));x.write_text(s.replace(old,new))
edit('multi-wire.h','#define ROUND_COUNT 12u','#define ROUND_COUNT 18u')
edit('attach.c','#include "../kernel_lifecycle.h"','#include "../kernel_lifecycle_bg66.h"')
edit('attach-contract.h','#define MODULE ','''#define PARK_GATE2 "ux0:data/vita-tailnet-park2-66.txt"
#define REARM_GATE2 "ux0:data/vita-tailnet-rearm2-66.txt"
#define RESUME_GATE2 "ux0:data/vita-tailnet-resume2-66.txt"
#define MODULE ''')
edit('native-local.h','if(seq==6){','if(seq==6||seq==12){\n   int second=seq==12;')
edit('native-local.h','if(!record(fd,"before_six_parked",1)||!wait_marker(PARK_GATE,PARK_VALUE))break;','if(!record(fd,second?"before_twelve_parked":"before_six_parked",1)||!wait_marker(second?PARK_GATE2:PARK_GATE,PARK_VALUE))break;\n   uint32_t prior=np_epoch;')
edit('native-local.h','np_real_wake(0,e)','np_real_wake(prior,e)')
edit('native-local.h','if(!record(fd,"wake_event",wake)||!record(fd,"retained_descriptor",1))break;','if(!record(fd,second?"wake_event2":"wake_event",wake)||!record(fd,second?"retained_descriptor2":"retained_descriptor",1))break;')
edit('native-local.h','marker_present(REARM_GATE,REARM_VALUE)','marker_present(second?REARM_GATE2:REARM_GATE,REARM_VALUE)')
edit('native-local.h','!record(fd,"wake_link_ready",1)||!wait_marker(RESUME_GATE,RESUME_VALUE)','!record(fd,second?"wake_link_ready2":"wake_link_ready",1)||!wait_marker(second?RESUME_GATE2:RESUME_GATE,RESUME_VALUE)')
edit('native-local.h','arp<4','arp<8')
edit('launcher.c','#define NP_HOST_READY 1','#include <psp2/appmgr.h>\n#include "../supervisor66.h"\nextern int vtWakeGate(void),vtBackgroundHandoff(unsigned,unsigned),vtBackgroundShouldStop(void);\nstatic BG66 supervisor;\nstatic int shell_ready=-1;')
edit('launcher.c','int main(void){','static int fixture(void){')
edit('launcher.c','if((uint32_t)sceIoGetstat("ux0:data/vita-tailnet-host-ready-66.txt",&st)!=0x80010002u)return 1;','if((uint32_t)sceIoGetstat(PARK_GATE2,&st)!=0x80010002u||(uint32_t)sceIoGetstat(REARM_GATE2,&st)!=0x80010002u||(uint32_t)sceIoGetstat(RESUME_GATE2,&st)!=0x80010002u)return 1;')
edit('launcher.c','if(!record(fd,"attempt",1))goto done;','if(!record(fd,"attempt",1)||!record(fd,"supervisor_pid",sceKernelGetProcessId())||!record(fd,"shell_epoch_initial",supervisor.shell_epoch))goto done;')
edit('launcher.c','sceKernelExitProcess(0);return 0;','return resume_abort?1:0;')
with (g/'launcher.c').open('a') as f:f.write('''
int main(void){
 int gate=vtWakeGate(),ticket=-1,rc=1;
 for(unsigned i=0;gate<0&&i<100;i++){sceKernelDelayThread(100000);gate=vtWakeGate();}
 if(gate>=0){ticket=vtBackgroundHandoff(3,0);if(ticket>0){supervisor=(BG66){.shell_epoch=gate,.session=1};rc=fixture();}}
 if(ticket>0)(void)vtBackgroundHandoff(4,(unsigned)ticket);
 (void)sceAppMgrDestroyAppByAppId(-2);return rc;
}
''')
edit('local-launcher.h','#include "../user_recovery.h"','#include "../user_recovery_bg66.h"')
edit('local-launcher.h','if(seq==6){','if(seq==6||seq==12){\n   int second=seq==12;')
edit('local-launcher.h','wait_io("\\nbefore_six_parked=0x00000001\\n",100,0)','wait_io(second?"\\nbefore_twelve_parked=0x00000001\\n":"\\nbefore_six_parked=0x00000001\\n",100,0)')
edit('local-launcher.h','if(!marker(fd,PARK_GATE,PARK_VALUE)||!record(fd,"ready_for_real_sleep",1)||!native_resume(fd,&udp,&resumed_s,original_n,idx,wifi_index,received))break;','''if(!bg66_park(&supervisor,received,1)||!marker(fd,second?PARK_GATE2:PARK_GATE,PARK_VALUE)||!record(fd,second?"ready_for_real_sleep2":"ready_for_real_sleep",1)||!native_resume(fd,&udp,&resumed_s,original_n,idx,wifi_index,received))break;''')
edit('local-launcher.h','if(!nap.event||(seq<6?nap.event()!=0:nap.event()!=resume_epoch))break;','if(!nap.event||!bg66_io(&supervisor,(uint32_t)nap.event(),vtWakeGate(),seq/6+1,vtBackgroundShouldStop()==1))break;')
edit('CMakeLists.txt','target_compile_definitions(vt_attach_kernel PRIVATE NP_EXISTING_DIAG_SLOT=1)','')
edit('CMakeLists.txt','SceProcessmgrForDriver_stub SceKernelSuspendForDriver_stub gcc)','SceProcessmgrForDriver_stub SceProcessmgrForKernel_363_stub SceKernelSuspendForDriver_stub gcc)')
edit('CMakeLists.txt','target_link_libraries(vt_attach_launcher taihen_stub SceIofilemgr_stub SceLibKernel_stub SceNetPs_stub)','target_link_libraries(vt_attach_launcher taihen_stub SceIofilemgr_stub SceLibKernel_stub SceNetPs_stub SceAppMgr_stub ${CMAKE_CURRENT_SOURCE_DIR}/../../4b413/build/stubs/libVitaTailnetResidentDiag_stub.a)')
edit('CMakeLists.txt','vita_create_self(eboot.bin vt_attach_launcher UNSAFE)','vita_create_self(eboot2.bin vt_attach_launcher UNSAFE)')
edit('CMakeLists.txt','vita_create_vpk(vita-native-sleep-65.vpk VTBG00003 eboot.bin VERSION 01.00 NAME "Native Sleep Probe 65" FILE ${CMAKE_BINARY_DIR}/vt_attach_bg66.skprx vt_attach_bg66.skprx FILE ${CMAKE_BINARY_DIR}/vt_event_bg66.suprx vt_event_bg66.suprx)','')
print('SUPERVISOR66_GENERATED')
