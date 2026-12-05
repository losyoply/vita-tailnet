"""BG67 + actual fresh Tailnet control/DERP/WG echo per parked session.
This is a real peer transport acceptance, NOT a system IP forwarding VPN.
Preserve BG67 unchanged. Never open competing native Core25 data owner.
"""
from pathlib import Path
import shutil
p=Path(__file__).resolve().parent;s=p/'generated-bg67';g=p/'generated-bg68';g.mkdir(exist_ok=True)
for f in s.iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-67.txt','-68.txt'),('VT67-','VT68-'),('0x67,','0x68,'),('vt_attach_bg67.skprx','vt_attach_bg68.skprx'),('vt_event_bg67.suprx','vt_event_bg68.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,old,new):
    x=g/f;t=x.read_text();assert t.count(old)==1,(f,old,t.count(old));x.write_text(t.replace(old,new))
for name in ('io_wrap.c','thread_wrap.c'):
    shutil.copy2(p.parent/'4b413'/name,g/name)
shutil.copy2(p.parent/'4b413'/'io_admission.h',g/'io_admission.h')
edit('thread_wrap.c','#include "../resident-resume/transport_epoch.h"','#include "../../resident-resume/transport_epoch.h"')
edit('launcher.c','static int record(SceUID fd,const char *k,uint32_t v){char b[64];unsigned n=field(b,k,v);return sceIoWrite(fd,b,n)==(int)n;}','''static int record(SceUID fd,const char *k,uint32_t v){char b[64];unsigned n=field(b,k,v);return sceIoWrite(fd,b,n)==(int)n;}
#include "../fresh_peer68.h"''')
edit('launcher.c','if(ticket>0){supervisor=(BG66){.shell_epoch=gate,.session=1};rc=fixture();}','if(ticket>0){supervisor=(BG66){.shell_epoch=gate,.session=1};if(vt_io_generation(gate)&&_vita_net_init()==0)rc=fixture();}')
edit('native-local.h','if(!record(fd,second?"before_twelve_parked":"before_six_parked",1)||!wait_marker(second?PARK_GATE2:PARK_GATE,PARK_VALUE))break;','''if(!record(fd,second?"before_twelve_parked":"before_six_parked",1))break;
   int parked_ok=0;for(unsigned tick=0;tick<1800;tick++){
    if(marker_present(STOP_GATE,STOP_VALUE)||np_kernel_event()!=np_epoch)break;
    if(marker_present(second?PARK_GATE2:PARK_GATE,PARK_VALUE)){parked_ok=1;break;}
    ksceKernelDelayThread(100000);
   }
   if(!parked_ok)break;''')
edit('local-launcher.h','   if(!bg66_park(&supervisor,received,1)||!marker','   if(!fresh_peer_round(fd,received/6))break;\n   if(!bg66_park(&supervisor,received,1)||!marker')
edit('local-launcher.h',' tx_ok=wait_io("\\nio_test_pass=0x00000001\\n",100,0);record(fd,"udp_tx_exact",tx_ok);',''' tx_ok=wait_io("\\nio_test_pass=0x00000001\\n",100,0);record(fd,"udp_tx_exact",tx_ok);
 if(tx_ok){if(sceNetSyscallClose(udp)<0)tx_ok=0;udp=-1;}
 if(tx_ok)tx_ok=fresh_peer_round(fd,3);
 record(fd,"fresh_peer_all_pass",tx_ok&&peer_passes==3);''')
edit('CMakeLists.txt','add_executable(vt_attach_launcher launcher.c)','add_executable(vt_attach_launcher launcher.c io_wrap.c thread_wrap.c)')
edit('CMakeLists.txt','target_link_libraries(vt_attach_launcher taihen_stub SceIofilemgr_stub SceLibKernel_stub SceNetPs_stub SceAppMgr_stub ${CMAKE_CURRENT_SOURCE_DIR}/../../4b413/build/stubs/libVitaTailnetResidentDiag_stub.a)','''target_link_libraries(vt_attach_launcher taihen_stub SceIofilemgr_stub SceLibKernel_stub SceNetPs_stub SceAppMgr_stub ${CMAKE_CURRENT_SOURCE_DIR}/../../4b413/build/stubs/libVitaTailnetResidentDiag_stub.a)
target_link_options(vt_attach_launcher PRIVATE -Wl,--wrap=sceKernelCreateThread -Wl,--wrap=sceKernelDeleteThread)
foreach(n sceNetInit sceNetTerm sceNetCtlInit sceNetCtlInetGetState sceNetSocket sceNetSocketClose sceNetAccept sceNetBind sceNetConnect sceNetListen sceNetRecv sceNetRecvfrom sceNetSend sceNetSendto sceNetGetpeername sceNetGetsockname sceNetGetsockopt sceNetSetsockopt sceNetEpollCreate sceNetEpollControl sceNetEpollWait sceNetEpollDestroy sceNetResolverCreate sceNetResolverStartNtoa sceNetResolverDestroy)
 target_link_options(vt_attach_launcher PRIVATE -Wl,--wrap=${n})
endforeach()
target_link_libraries(vt_attach_launcher -Wl,--start-group ${CMAKE_CURRENT_SOURCE_DIR}/../fresh-peer68.a pthread c m k SceLibKernel_stub SceKernelThreadMgr_stub SceKernelModulemgr_stub SceSysmem_stub SceIofilemgr_stub SceNetPs_stub SceNet_stub SceNetCtl_stub SceSysmodule_stub SceRtc_stub ScePower_stub SceAppMgr_stub SceNotificationUtil_stub_weak -Wl,--end-group gcc)''')
print('BG68_GENERATED')
