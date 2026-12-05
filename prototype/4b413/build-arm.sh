#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
p=prototype/4b413;c=build-baseline/turbo/core
mkdir -p "$p/build-arm"
inc="-I$p/generated -I$p -Iprototype/4b38d -Iprototype/4b2f2 -Iprototype/4b30c -Iprototype/4b35c -Iprototype/4b38b/generated -Iprototype/4b38b -Iprototype/4b384 -Iprototype/4b382 -Iprototype/4b380 -Iprototype/4b378 -Iprototype/4b36b -Iprototype/4b369 -Iprototype/4b367 -Iprototype/4b366 -Iprototype/4b365 -Iprototype/4b363 -Iprototype/4b345 -Iprototype/4b354 -Iprototype/4b35a -Iprototype/4b35e -Iprototype/4b360 -Iprototype/4b347 -Iprototype/4b347/generated -Iprototype/4b2f2/core -Iprototype/4b315 -Iprototype/4b35b -Iprototype/4b30f -Iprototype/4b31f -Iprototype/4b31b -Iprototype/4b30b -Iprototype/4b305 -Iprototype/4b356"
for unit in kernel worker vita-pin native vita-life native_owner config manager multip_peer wire scheduler channel life edge; do
 arm-vita-eabi-gcc -std=gnu11 -Wall -Wextra -Werror -O2 -ffreestanding -DTN_SHIM_VITA -DTN_POOL_SLOTS=2 -DTN_HASH_SLOTS=2 -I$c/include -I$c/shim/include -I$c/../third_party/openbsd/sys -include $c/include/tn_shim.h $inc -c "$p/generated/$unit.c" -o "$p/build-arm/$unit.o"
done
for unit in helper vita_dynamic_alias vita_host_route user; do
 arm-vita-eabi-gcc -std=gnu11 -Wall -Wextra -Werror -O2 -ffreestanding $inc -c "$p/generated/$unit.c" -o "$p/build-arm/$unit.o"
done
arm-vita-eabi-size "$p/build-arm/"*.o
echo VTD3_LIFECYCLE_ARM_PASS
