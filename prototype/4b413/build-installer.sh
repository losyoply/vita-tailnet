#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
p=prototype/4b413;b=$p/build
arm-vita-eabi-gcc -std=gnu11 -O2 -Wall -Wextra -Werror -I "$p/installer" -I "$b" -Iprototype/4b375/upstream/BG-App-PSV/appmain -c "$p/installer.c" -o "$b/installer.o"
arm-vita-eabi-gcc -Wl,-q -Wl,-z,nocopyreloc "$b/installer.o" prototype/4b364/build-arm/os_audit.o -lSceNetPs_stub -lSceDisplay_stub -lSceCtrl_stub -lSceIofilemgr_stub -lSceLibKernel_stub -lSceAppMgr_stub -lSceAppUtil_stub -lSceSysmem_stub -lk -o "$b/installer.elf"
vita-elf-create "$b/installer.elf" "$b/installer.velf"
vita-make-fself "$b/installer.velf" "$b/installer.bin"
vita-mksfoex -s TITLE_ID=VTBI00001 -s APP_VER=01.25 -s VERSION=01.25 'Tailnet Sleep Core Setup' "$b/installer.sfo"
vita-pack-vpk -s "$b/installer.sfo" -b "$b/installer.bin" -a "$b/vt_dynamic.skprx"=vt_dynamic.skprx -a "$b/vt_wake_reporter.suprx"=vt_wake_reporter.suprx "$b/Tailnet-Sleep-Core-Setup.vpk"
echo DUAL_INSTALL_BUILD_PASS
