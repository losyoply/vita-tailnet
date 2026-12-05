"""RC3 enrollment + hardware-accepted BG91 resident lifecycle.

Strict descriptor ownership applies during enrollment only. Switch exactly
once, on the main owner, after its complete retirement is positively proved.
The resident path uses BG91's original I/O and thread/epoch fencing, not a
bypass of a live BG93 registry. Keep both original generated trees intact.
"""
from pathlib import Path
import shutil

service = Path(__file__).resolve().parent
root = service.parent / 'native-sleep-isolated'
base = root / 'generated-bg91'
out = root / 'generated-bg91-login-rc3'
out.mkdir(exist_ok=True)
for f in base.iterdir():
    if f.is_file():
        shutil.copyfile(f, out / f.name)

def replace(s, a, b):
    assert s.count(a) == 1, a
    return s.replace(a, b)

def edit(name, a, b):
    p = out / name
    p.write_text(replace(p.read_text(), a, b))

edit('CMakeLists.txt', 'release-resident87.a', 'release-login-rc3.a')
edit('CMakeLists.txt', 'target_include_directories(vt_attach_launcher PRIVATE',
     'target_compile_definitions(vt_attach_launcher PRIVATE VT_LOGIN_ENROLLMENT=1)\n'
     'target_include_directories(vt_attach_launcher PRIVATE')

# Preserve the actual BG91 adapter's implementation after promotion; the
# same wrapper signatures dispatch to a separate enrollment-only adapter.
strict = (service / 'managed93-io.h').read_text().replace('__wrap_', 'vt_login_')
strict = replace(strict, 'int vt_io_generation(int g)', 'static int vt_login_io_generation(int g)')
old = (base / 'io_wrap.c').read_text()
old = replace(old, 'int vt_io_generation(int g){return vt_thread_publish(g);}', '''static unsigned resident91;
static int is_resident91(void){return __atomic_load_n(&resident91,__ATOMIC_ACQUIRE)!=0;}
int vt_io_generation(int g){return is_resident91()?vt_thread_publish(g):vt_login_io_generation(g);}
/* Main-thread admission plus exact empty/healthy enrollment registry. */
int vt91_promote_resident(int g){
 if(is_resident91()||g<0||g!=vtWakeIoGate()||!vt_login_io_generation(g))return 0;
 alock();int ok=ar_empty(&ar)&&!ar.session&&g==vtWakeIoGate();
 if(ok)__atomic_store_n(&resident91,1,__ATOMIC_RELEASE);
 aunlock();return ok;
}''')
old = replace(old, 'static int permit(int cleanup)', 'static int permit91(int cleanup)')
old = replace(old, 'if(!permit(mode))return (int)SCE_NET_ERROR_ENETDOWN;return __real_##n args;',
              'if(!is_resident91())return vt_login_##n args;if(!permit91(mode))return (int)SCE_NET_ERROR_ENETDOWN;return __real_##n args;')
(out / 'io_wrap.c').write_text(strict + '\n\n' + old)

# Retain the validated QR/authorization cancellation observer only for
# enrollment. BG91's peer lifecycle never arms it, and never uses its trip.
edit('launcher.c', '#include "fresh_peer78.h"',
     '#include "../../release-service/managed93-vita.h"\n#include "fresh_peer78.h"')
edit('launcher.c', 'int main(void){',
     '#include "../../release-service/login-controller.h"\nextern int vt91_promote_resident(int);\n\nint main(void){')
edit('launcher.c', 'int gate=vtWakeGate(),ticket=-1,rc=1;',
     'vlc_log("login_child_main",1);int gate=vtWakeGate(),ticket=-1,rc=1;')
edit('launcher.c', 'if(gate>=0){ticket=vtBackgroundHandoff(3,0);if(ticket>0){supervisor=(BG66){.shell_epoch=gate,.session=1};if(vt_io_generation(gate)&&_vita_net_init()==0)rc=fixture();}}',
     '''vlc_log("login_child_wake",gate);
 if(gate>=0){ticket=vtBackgroundHandoff(3,0);vlc_log("login_child_claim",ticket>0?0:ticket);
  if(ticket>0){supervisor=(BG66){.shell_epoch=gate,.session=1};int io=vt_io_generation(gate);vlc_log("login_child_io",io);
   if(io){int net=_vita_net_init();vlc_log("login_child_net_init",net);
    if(net==0){int login=vlc_run((unsigned)ticket,gate);
     if(login==VL_RUN_PROMOTE){int promoted=vt91_promote_resident(supervisor.shell_epoch);vlc_log("resident91_promote",promoted);
      if(promoted)rc=fixture();else{(void)vlc_terminal(VL_UNCERTAIN);for(;;)sceKernelDelayThread(1000000);}}
     else if(login==VL_RUN_UNCERTAIN){for(;;)sceKernelDelayThread(1000000);}else rc=0;
    }
   }
  }
 }''')

# Assert critical resident code is exactly the accepted baseline before
# the isolated first-heartbeat compatibility fix below.
for name in ['thread_wrap.c', 'fresh_peer78.h', 'managed91-wake.h',
             'pilot70-user.h', 'pilot70-kernel.h', 'native-local.h',
             'local-launcher.h', 'attach-contract.h', 'attach.c']:
    assert (out / name).read_bytes() == (base / name).read_bytes(), name

# Hardware evidence: after the user woke the console before launching the
# service, shell epoch was 6 while the newly attached native epoch was 0.
# The first heartbeat failed ESTALE (0x85); previous BG91 assumed shell 0.
# Keep every later wake/lease/route check identical. This changes only the
# first binding from the already validated title/main thread.
edit('pilot70-kernel.h', '#include "../../release-service/managed90-lifecycle.h"',
     '#include "../../release-service/initial-shell-bind.h"')
edit('pilot70-kernel.h', '(p90_bind_shell?!m90_shell_bind(p90_shell,(int)m.shell):m.shell!=(unsigned)p90_shell)',
     '!initial_shell_match(p90_bind_shell,p90_shell,(int)m.shell)')
edit('pilot70-kernel.h', 'p90_bind_shell=session!=1;',
     'p90_bind_shell=session==1?SHELL_FIRST:SHELL_AFTER_WAKE;')
print('BG91_LOGIN_GENERATED: original resident lifecycle + isolated enrollment + first shell binding')
