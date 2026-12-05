#!/bin/sh
# Rust code/feature unchanged from 4b3f9; reuse only its compiled archive.
set -eu
cd "$(dirname "$0")/../.."
p=prototype/4b413;b=$p/build
mkdir -p "$b"
archive=$b/bg-resident-resume-probe.a
arm-vita-eabi-gcc -std=gnu11 -O2 -Wall -Wextra -Werror -Wl,-q -Wl,-z,nocopyreloc -Wl,--defsym=__sce_headroom=0x1000 "$p/entry.c" "$p/io_wrap.c" "$p/thread_wrap.c" -Wl,--wrap=sceKernelCreateThread -Wl,--wrap=sceKernelDeleteThread -Wl,--wrap=sceNetInit -Wl,--wrap=sceNetTerm -Wl,--wrap=sceNetCtlInit -Wl,--wrap=sceNetCtlInetGetState -Wl,--wrap=sceNetSocket -Wl,--wrap=sceNetSocketClose -Wl,--wrap=sceNetAccept -Wl,--wrap=sceNetBind -Wl,--wrap=sceNetConnect -Wl,--wrap=sceNetListen -Wl,--wrap=sceNetRecv -Wl,--wrap=sceNetRecvfrom -Wl,--wrap=sceNetSend -Wl,--wrap=sceNetSendto -Wl,--wrap=sceNetGetpeername -Wl,--wrap=sceNetGetsockname -Wl,--wrap=sceNetGetsockopt -Wl,--wrap=sceNetSetsockopt -Wl,--wrap=sceNetEpollCreate -Wl,--wrap=sceNetEpollControl -Wl,--wrap=sceNetEpollWait -Wl,--wrap=sceNetEpollDestroy -Wl,--wrap=sceNetResolverCreate -Wl,--wrap=sceNetResolverStartNtoa -Wl,--wrap=sceNetResolverDestroy "$p/power_watch.c" "$p/audit_export.c" "$archive" "$b/stubs/libVitaTailnetResidentDiag_stub.a" -Wl,--start-group -lpthread -lc -lm -lk -lSceLibKernel_stub -lSceKernelThreadMgr_stub -lSceKernelModulemgr_stub -lSceSysmem_stub -lSceIofilemgr_stub -lSceNetPs_stub -lSceNet_stub -lSceNetCtl_stub -lSceSysmodule_stub -lSceRtc_stub -lScePower_stub -lSceAppMgr_stub -lSceNotificationUtil_stub_weak -Wl,--end-group -lgcc -o "$b/background.elf"
vita-elf-create "$b/background.elf" "$b/background.velf"
vita-make-fself -c "$b/background.velf" "$b/eboot2.bin"
echo CHILD_RELINK_PASS
