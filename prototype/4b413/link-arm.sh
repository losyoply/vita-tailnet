#!/bin/sh
# Link inspection only. No VELF/SELF packaging or deployment.
set -eu
cd "$(dirname "$0")/../.."
p=prototype/4b413;g=prototype/4b413;b=prototype/4b347/build-arm;c=build-baseline/turbo/core;o=$p/build-arm
for unit in route-plan life-bridge; do
 src="$g/generated/$unit.c"
 if [ "$unit" = life-bridge ]; then src=prototype/4b30b/life-bridge.c; fi
 arm-vita-eabi-gcc -std=gnu11 -Wall -Wextra -Werror -O2 -ffreestanding -DTN_SHIM_VITA -DTN_POOL_SLOTS=2 -DTN_HASH_SLOTS=2 -I$c/include -I$c/shim/include -I$c/../third_party/openbsd/sys -include $c/include/tn_shim.h -I$g/generated -Iprototype/4b305 -c "$src" -o "$o/$unit.o"
done
arm-vita-eabi-gcc -std=gnu11 -O2 -Wall -Wextra -Werror -ffreestanding -DVT_INTEGRATED_CORE -c "$p/wake_kernel.c" -o "$o/wake_kernel.o"
arm-vita-eabi-gcc -std=gnu11 -Wall -Wextra -Werror -O2 -ffreestanding -c prototype/resident-resume/resume_plan.c -o "$o/resume_plan.o"
arm-vita-eabi-gcc -nostdlib -nostartfiles -Wl,-q -Wl,--defsym=__sce_headroom=0x1000 -Wl,-e,module_start "$o/kernel.o" "$o/resume_plan.o" "$o/wake_kernel.o" "$o/worker.o" "$o/vita-pin.o" "$g/build-arm/native.o" "$g/build-arm/vita-life.o" "$g/build-arm/edge.o" "$g/build-arm/channel.o" "$g/build-arm/life.o" "$g/build-arm/config.o" "$g/build-arm/manager.o" "$g/build-arm/multip_peer.o" "$g/build-arm/native_owner.o" "$g/build-arm/scheduler.o" "$g/build-arm/wire.o" "$o/route-plan.o" "$o/life-bridge.o" "$b/fault.o" "$b/pin.o" prototype/4b346/build-arm/vita_identity.o "$c/build/vita/libtncore.a" -lSceNetPsForDriver_stub -lSceModulemgrForDriver_stub -lSceModulemgrForKernel_363_stub -ltaihenModuleUtils_stub -lSceIofilemgrForDriver_stub -lSceSysclibForDriver_stub -lSceThreadmgrForDriver_stub -lSceSysmemForDriver_stub -lSceSysmemForKernel_363_stub -lSceSblSsMgrForDriver_stub -lSceRtcForDriver_stub -lSceDebugForDriver_stub -lSceProcessmgrForDriver_stub -lSceProcessmgrForKernel_363_stub -lSceProcEventForDriver_stub -lSceSysrootForKernel_stub -lSceSysrootForDriver_stub -lSceKernelSuspendForDriver_stub -lgcc -o "$o/network-linkcheck.elf"
arm-vita-eabi-gcc -nostartfiles -Wl,-q -Wl,-e,module_start "$o/helper.o" "$o/vita_dynamic_alias.o" "$o/vita_host_route.o" "$g/build-arm/user.o" prototype/4b364/build-arm/stubs/libVitaTailnetResidentDiag_stub.a -lSceNetPs_stub -lSceLibKernel_stub -o "$o/helper-linkcheck.elf"
arm-vita-eabi-size "$o/network-linkcheck.elf" "$o/helper-linkcheck.elf"
echo VTD3_FULL_LINK_PASS
