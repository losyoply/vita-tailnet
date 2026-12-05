"""Generate an independent, native-only sleep fixture from proven 4b2ec."""
from pathlib import Path
import shutil
import sys

p = Path(__file__).resolve().parent
base = p.parent / '4b2ec'
reuse_slot = '--existing-diag-slot' in sys.argv
host_ready = '--host-ready' in sys.argv
identity65 = '--identity65' in sys.argv
assert not identity65 or host_ready
assert not host_ready or reuse_slot
g = p / ('generated-id65' if identity65 else 'generated-host64' if host_ready else 'generated-slot41' if reuse_slot else 'generated')
g.mkdir(exist_ok=True)
for f in base.iterdir():
    if f.is_file() and (f.suffix in ('.c', '.h', '.yml') or f.name == 'CMakeLists.txt'):
        shutil.copy2(f, g / f.name)

def edit(file, old, new):
    f = g / file
    s = f.read_text()
    assert s.count(old) == 1, (file, old, s.count(old))
    f.write_text(s.replace(old, new))

# New title, fresh logs and fixture MAC. Never overwrite old evidence.
for f in g.iterdir():
    s = f.read_text()
    for a,b in [('VTDI00027','VTDI00063'),('VT27-','VT63-'),('VitaTailnetNetIO27','VitaNativeSleep63'),('vita-tailnet-netio-27','vita-native-sleep-63'),('Vita Tailnet Net IO 27','Native Sleep Probe 63'),('vt_attach27','vt_attach63'),('vt27_','vt63_'),('-27.txt','-63.txt'),('0x27,','0x63,')]:
        s=s.replace(a,b)
    f.write_text(s)

edit('attach-contract.h', '#define MODULE ', '''#define PARK_GATE "ux0:data/vita-tailnet-park-63.txt"
#define PARK_VALUE "VT63-PARK\\n"
#define REARM_GATE "ux0:data/vita-tailnet-rearm-63.txt"
#define REARM_VALUE "VT63-REARM\\n"
#define RESUME_GATE "ux0:data/vita-tailnet-resume-63.txt"
#define RESUME_VALUE "VT63-RESUME\\n"
#define MODULE ''')
edit('attach.c','#include <taihen.h>','#include <taihen.h>\n#include "../kernel_lifecycle.h"')
edit('attach.c','static int owned(uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){return cont','static int descriptor_owned(uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){return cont')
edit('attach.c','&&(quiet()||(__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)&&!__atomic_load_n(&events[1],__ATOMIC_RELAXED)));}', ''';}
static unsigned stop_baseline;
static int owned(uint32_t cont,uint32_t a,uint32_t f,const uint8_t mac[6]){return np_kernel_io()&&descriptor_owned(cont,a,f,mac)&&(quiet()||(__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)&&__atomic_load_n(&events[1],__ATOMIC_RELAXED)==stop_baseline));}''')
edit('attach.c',' worker=ksceKernelCreateThread',' if(np_register()<0)return -1;\n worker=ksceKernelCreateThread')
edit('native-local.h','  unsigned len=round_size(seq);int match=0;', '''  if(seq==6){
   if(!record(fd,"before_six_parked",1)||!wait_marker(PARK_GATE,PARK_VALUE))break;
   uint32_t wake=0;for(unsigned tick=0;tick<6000;tick++){
    if(marker_present(STOP_GATE,STOP_VALUE))break;
    uint32_t e=np_kernel_event();if(np_real_wake(0,e)){wake=e;break;}
    ksceKernelDelayThread(100000);
   }
   if(!wake||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev||desc[D_RX]!=rx||desc[D_DEQ]!=deq)break;
   if(!record(fd,"wake_event",wake)||!record(fd,"retained_descriptor",1))break;
   int armed=0;for(unsigned tick=0;tick<750&&np_kernel_event()==wake;tick++){
    if(marker_present(STOP_GATE,STOP_VALUE))break;
    if(marker_present(REARM_GATE,REARM_VALUE)){armed=1;break;}
    ksceKernelDelayThread(100000);
   }
   if(!armed||np_kernel_event()!=wake||!descriptor_owned(cont,a,f,mac)||desc[D_EVENT]!=ev)break;
   stop_baseline=__atomic_load_n(&events[1],__ATOMIC_ACQUIRE);
   np_kernel_set_epoch(wake);
   if(!owned(cont,a,f,mac))break;
   int link=((event_fn)(uintptr_t)ev)(desc,0,0,1,NULL,0);
   if(!record(fd,"wake_link_rc",link)||link||!record(fd,"wake_link_ready",1)||!wait_marker(RESUME_GATE,RESUME_VALUE)||!np_kernel_io())break;
  }
  unsigned len=round_size(seq);int match=0;''')
edit('native-local.h','if(__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE))record(fd,"cleanup_gate",wait_marker(CLEAN_GATE,CLEAN_VALUE));','if(__atomic_load_n(&io_enabled,__ATOMIC_ACQUIRE)&&np_kernel_io())record(fd,"cleanup_gate",wait_marker(CLEAN_GATE,CLEAN_VALUE));')
edit('launcher.c','#include <taihen.h>','#include <taihen.h>\n#include <psp2/kernel/modulemgr.h>\n#include <psp2/net/netctl.h>\n#include "../probe.h"\n#include "../event_api.h"\nstatic NativeEventAPI nap;\nstatic int resume_abort;')
edit('launcher.c',' int s=-1;unsigned before=0',' int s=-1;unsigned before=0')
edit('launcher.c',' if(!record(fd,"load_result",mod)||mod<0)goto done;', ''' if(!record(fd,"load_result",mod)||mod<0)goto done;
 NativeEventAPI *ap=&nap;int helper_status=-1;
 SceUID hm=sceKernelLoadStartModule("ux0:app/VTDI00063/vt_event.suprx",sizeof ap,&ap,0,NULL,&helper_status);
 if(!record(fd,"event_helper",hm)||hm<0||helper_status||!nap.event||nap.event()!=0)goto done;''')
edit('launcher.c',' rc=query(s,"wlan0",FLAGS,&v);record(fd,"after_wifi_rc",rc);',' if(resume_abort||resume_epoch>=0)goto done;\n rc=query(s,"wlan0",FLAGS,&v);record(fd,"after_wifi_rc",rc);')
edit('launcher.c','done:if(s>=0)sceNetSyscallClose(s);','done:if(s>=0&&!resume_abort)sceNetSyscallClose(s);')
edit('launcher.c',' if((uint32_t)r!=0x80010002u', ''' if((uint32_t)sceIoGetstat(PARK_GATE,&st)!=0x80010002u||(uint32_t)sceIoGetstat(REARM_GATE,&st)!=0x80010002u||(uint32_t)sceIoGetstat(RESUME_GATE,&st)!=0x80010002u)return 1;
 if((uint32_t)r!=0x80010002u''')
edit('local-launcher.h','static void local_test(', '#include "../user_recovery.h"\nstatic void local_test(')
edit('local-launcher.h',' unsigned received=0,sent_count=0;', ' unsigned received=0,sent_count=0;int parked=0;')
# parked is declared before any goto targets, not in the middle of the function.
edit('local-launcher.h','unsigned received=0,sent_count=0;int parked=0;', 'unsigned received=0,sent_count=0;')
edit('local-launcher.h',' int udp=-1,configured=0,',' int parked=0,original_s=s,resumed_s=-1;int udp=-1,configured=0,')
edit('local-launcher.h','  unsigned len=round_size(seq);if(!record(fd,"round",seq+1)', '''  if(seq==6){
   if(!wait_io("\\nbefore_six_parked=0x00000001\\n",100,0))break;
   if(sceNetSyscallClose(udp)<0){udp=-1;break;}udp=-1;
   parked=1;
   if(!marker(fd,PARK_GATE,PARK_VALUE)||!record(fd,"ready_for_real_sleep",1)||!native_resume(fd,&udp,&resumed_s,original_n,idx,wifi_index,received))break;
   s=resumed_s;
  }
  if(!nap.event||(seq<6?nap.event()!=0:nap.event()!=resume_epoch))break;
  unsigned len=round_size(seq);if(!record(fd,"round",seq+1)''')
edit('local-launcher.h','done:\n if(udp>=0)sceNetSyscallClose(udp);','''done:
 if((parked&&(!rx_ok||!tx_ok||!nap.event||nap.event()!=resume_epoch))||(!parked&&nap.event&&nap.event()!=0)){
  resume_abort=1;record(fd,"sleep_fixture_failed_no_cleanup",1);return;
 }
 if(udp>=0)sceNetSyscallClose(udp);''')
edit('local-launcher.h','record(fd,"local_io_pass",rx_ok&&tx_ok&&cleanup_ok&&wifi&&worker_ok&&quiesced&&baseline&&stable&&mtu);','record(fd,"local_io_pass",rx_ok&&tx_ok&&cleanup_ok&&wifi&&worker_ok&&quiesced&&baseline&&stable&&mtu);if(s!=original_s&&nap.event&&nap.event()==resume_epoch)sceNetSyscallClose(s);')
edit('attach.yml','  main:\n    start: module_start\n    stop: module_stop','''  main:
    start: module_start
    stop: module_stop
  libraries:
    VitaNativeSleepEvent63:
      syscall: true
      functions:
        - vtNativeSleepEvent''')
edit('CMakeLists.txt','SceSysmemForKernel_363_stub gcc)','SceSysmemForKernel_363_stub SceSysrootForKernel_stub SceProcessmgrForDriver_stub SceKernelSuspendForDriver_stub gcc)')
edit('CMakeLists.txt','set(VITA_ELF_CREATE_FLAGS "")','''vita_create_stubs(vt_event_stubs vt_attach_kernel ${CMAKE_SOURCE_DIR}/attach.yml KERNEL)
set(VITA_ELF_CREATE_FLAGS "")''')
edit('CMakeLists.txt','target_link_libraries(vt_attach_launcher taihen_stub SceIofilemgr_stub SceLibKernel_stub SceNetPs_stub)','''target_link_libraries(vt_attach_launcher taihen_stub SceIofilemgr_stub SceLibKernel_stub SceNetPs_stub SceNetCtl_stub)
add_executable(vt_event_helper ../event_helper.c)
target_link_options(vt_event_helper PRIVATE -nostartfiles -Wl,-e,module_start)
add_dependencies(vt_event_helper vt_event_stubs)
target_link_libraries(vt_event_helper ${CMAKE_CURRENT_BINARY_DIR}/libVitaNativeSleep63_stub.a SceLibKernel_stub)
vita_create_self(vt_event.suprx vt_event_helper CONFIG ${CMAKE_SOURCE_DIR}/../event_helper.yml UNSAFE)
set(VITA_ELF_CREATE_FLAGS "")
set(VITA_MAKE_FSELF_FLAGS "")''')
edit('CMakeLists.txt','FILE ${CMAKE_BINARY_DIR}/vt_attach.skprx vt_attach.skprx)','FILE ${CMAKE_BINARY_DIR}/vt_attach.skprx vt_attach.skprx FILE ${CMAKE_BINARY_DIR}/vt_event.suprx vt_event.suprx)')
if reuse_slot:
    for file in ('launcher.c','attach-contract.h','CMakeLists.txt'):
        f=g/file
        f.write_text(f.read_text().replace('VTDI00063','VTDI00041'))
    edit('CMakeLists.txt','add_executable(vt_attach_kernel attach.c)','add_executable(vt_attach_kernel attach.c)\ntarget_compile_definitions(vt_attach_kernel PRIVATE NP_EXISTING_DIAG_SLOT=1)')
if host_ready:
    edit('launcher.c','#include <psp2/net/netctl.h>','#define NP_HOST_READY 1')
    edit('launcher.c','static int resume_abort;','static int resume_abort,control_retired;')
    edit('launcher.c','if(s>=0&&!resume_abort)sceNetSyscallClose(s);','if(s>=0&&!resume_abort&&!control_retired)sceNetSyscallClose(s);')
    edit('local-launcher.h','int parked=0,original_s=s,resumed_s=-1;','int parked=0,resumed_s=-1;')
    edit('local-launcher.h','   parked=1;','   parked=1;control_retired=1;\n   if(sceNetSyscallClose(s)<0)break;\n   s=-1;')
    edit('local-launcher.h','if(s!=original_s&&nap.event&&nap.event()==resume_epoch)sceNetSyscallClose(s);','if(resumed_s>=0&&nap.event&&nap.event()==resume_epoch)sceNetSyscallClose(resumed_s);')
    edit('native-local.h','tick<750&&np_kernel_event()==wake','tick<6000&&np_kernel_event()==wake')
    edit('launcher.c','if((uint32_t)sceIoGetstat(PARK_GATE,&st)','if((uint32_t)sceIoGetstat("ux0:data/vita-tailnet-host-ready-64.txt",&st)!=0x80010002u)return 1;\n if((uint32_t)sceIoGetstat(PARK_GATE,&st)')
    edit('CMakeLists.txt','SceNetPs_stub SceNetCtl_stub)','SceNetPs_stub)')
    for f in g.iterdir():
        if not f.is_file():continue
        s=f.read_text()
        for a,b in [('-63.txt','-64.txt'),('VT63-','VT64-'),('0x63,','0x64,'),('vita-native-sleep-63.vpk','vita-native-sleep-64.vpk'),('Native Sleep Probe 63','Native Sleep Probe 64')]:s=s.replace(a,b)
        f.write_text(s)
if identity65:
    edit('launcher.c','#define NP_HOST_READY 1','#define NP_HOST_READY 1\n#define NP_IDENTITY65 1')
    edit('CMakeLists.txt','add_executable(vt_attach_launcher launcher.c)','add_executable(vt_attach_launcher launcher.c)\ntarget_include_directories(vt_attach_launcher PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})')
    edit('local-launcher.h','#include "../user_recovery.h"','#include "../wake_identity.h"\n#include "../user_recovery.h"')
    edit('local-launcher.h','int stable=final_index(&base,original_n,&post,an,&repeat,bn,local_mac)==idx;','int stable=wake_final_index(&base,original_n,&post,an,&repeat,bn,local_mac)==idx;')
    for f in g.iterdir():
        if not f.is_file():continue
        s=f.read_text()
        for a,b in [('-64.txt','-65.txt'),('VT64-','VT65-'),('0x64,','0x65,'),('vita-native-sleep-64.vpk','vita-native-sleep-65.vpk'),('Native Sleep Probe 64','Native Sleep Probe 65')]:s=s.replace(a,b)
        f.write_text(s)
print('NATIVE_SLEEP_FIXTURE_GENERATED')
