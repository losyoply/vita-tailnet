"""Separate BG69: six local rounds, BG68 authenticated echo, then one
actual routed UDP socket roundtrip. No suspend in the live pilot.
Never overwrite the hardware-tested BG68 artifacts or auto-install.
"""
from pathlib import Path
p=Path(__file__).resolve().parent;s=p/'generated-bg68';g=p/'generated-bg69';g.mkdir(exist_ok=True)
for f in s.iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-68.txt','-69.txt'),('VT68-','VT69-'),('0x68,','0x69,'),('vt_attach_bg68.skprx','vt_attach_bg69.skprx'),('vt_event_bg68.suprx','vt_event_bg69.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,old,new):
    x=g/f;t=x.read_text();assert t.count(old)==1,(f,old,t.count(old));x.write_text(t.replace(old,new))
edit('multi-wire.h','#define ROUND_COUNT 18u','#define ROUND_COUNT 6u')
edit('attach.yml','        - vtNativeSleepEvent','        - vtNativeSleepEvent\n        - vtPilot69')
edit('native-local.h','static uint8_t tx_frame_buf[FRAME_MAX],rx_frame_buf[FRAME_MAX];','#include "../pilot69-kernel.h"\nstatic uint8_t tx_frame_buf[FRAME_MAX],rx_frame_buf[FRAME_MAX];')
edit('native-local.h','success=completed==ROUND_COUNT;','success=completed==ROUND_COUNT;\n if(success)success=pilot69_worker(&q,rx,ev,deq);')
edit('launcher.c','#include "../event_api.h"','#include "../pilot69-api.h"\nint (*pilot_call)(void *,unsigned);')
edit('launcher.c','helper_status||!nap.event||nap.event()!=0)goto done;','helper_status||!nap.event||nap.event()!=0||!nap.pilot)goto done;\n pilot_call=nap.pilot;')
edit('local-launcher.h','#include "../user_recovery_bg66.h"','#include "../user_recovery_bg66.h"\n#include "../pilot69-user.h"')
edit('local-launcher.h','tx_ok=wait_io("\\nio_test_pass=0x00000001\\n",100,0);record(fd,"udp_tx_exact",tx_ok);\n if(tx_ok){if(sceNetSyscallClose(udp)<0)tx_ok=0;udp=-1;}\n if(tx_ok)tx_ok=fresh_peer_round(fd,3);\n record(fd,"fresh_peer_all_pass",tx_ok&&peer_passes==3);','''tx_ok=sent_count==ROUND_COUNT;record(fd,"udp_tx_exact",tx_ok);
 if(tx_ok){if(sceNetSyscallClose(udp)<0)tx_ok=0;udp=-1;}
 pilot_log=fd;pilot_fd=s;pilot_n=original_n;pilot_idx=idx;pilot_wifi=wifi_index;
 if(tx_ok)tx_ok=fresh_peer_round(fd,1)&&pilot_pass;
 if(resume_abort){record(fd,"pilot_cleanup_quarantined",1);return;}
 if(tx_ok)tx_ok=wait_io("\\nio_test_pass=0x00000001\\n",100,0);
 record(fd,"fresh_peer_all_pass",tx_ok&&peer_passes==1);''')
edit('CMakeLists.txt','add_executable(vt_attach_kernel attach.c)','add_executable(vt_attach_kernel attach.c ../forward-session.c ../../4b413/generated/edge.c)')
edit('CMakeLists.txt','add_executable(vt_attach_launcher launcher.c io_wrap.c thread_wrap.c)','add_executable(vt_attach_launcher launcher.c io_wrap.c thread_wrap.c ../forward-route.c ../../4b413/generated/vita_host_route.c)')
edit('CMakeLists.txt','target_include_directories(vt_attach_launcher PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})','target_include_directories(vt_attach_launcher PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${CMAKE_CURRENT_SOURCE_DIR}/../../4b413/generated ${CMAKE_CURRENT_SOURCE_DIR}/../../4b38d ${CMAKE_CURRENT_SOURCE_DIR}/../../4b384)')
edit('CMakeLists.txt','/../fresh-peer68.a','/../fresh-peer69.a')
edit('CMakeLists.txt','add_executable(vt_event_helper ../event_helper.c)','add_executable(vt_event_helper ../pilot69-helper.c)')
print('BG69_GENERATED')
