#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
p=prototype/4b413;b=$p/build;core=prototype/4b3ee
mkdir -p "$b"
arm-vita-eabi-gcc -std=gnu11 -O2 -Wall -Wextra -Werror -ffreestanding -I"$core" -I"$core/generated" -Iprototype/4b38d -Iprototype/4b384 -Iprototype/4b382 -Iprototype/4b380 -Iprototype/4b2f2 -Iprototype/4b35c -Iprototype/4b38b -Iprototype/4b378 -Iprototype/4b36b -Iprototype/4b369 -Iprototype/4b367 -Iprototype/4b366 -Iprototype/4b365 -Iprototype/4b363 -Iprototype/4b345 -Iprototype/4b354 -Iprototype/4b35a -Iprototype/4b35e -Iprototype/4b360 -Iprototype/4b347 -Iprototype/4b347/generated -Iprototype/4b2f2/core -Iprototype/4b315 -Iprototype/4b35b -Iprototype/4b30f -Iprototype/4b31f -Iprototype/4b31b -Iprototype/4b30b -Iprototype/4b305 -Iprototype/4b356 -Iprototype/4b30c -c "$p/helper.c" -o "$b/helper.o"
arm-vita-eabi-gcc -nostartfiles -Wl,-q -Wl,-e,module_start "$b/helper.o" "$p/build-arm/vita_dynamic_alias.o" "$p/build-arm/vita_host_route.o" "$p/build-arm/user.o" "prototype/4b39d/build-arm/stubs/libVitaTailnetResidentDiag_stub.a" "$b/stubs/libVitaTailnetResidentDiag_stub.a" -lSceNetCtl_stub -lSceNetPs_stub -lSceLibKernel_stub -o "$b/helper.elf"
vita-elf-create -e prototype/4b364/generated/helper.yml "$b/helper.elf" "$b/helper.velf"
vita-make-fself -c "$b/helper.velf" "$b/vt_dynamic_sleep.suprx"
