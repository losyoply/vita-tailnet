#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
p=prototype/4b412;b=$p/build;prior=prototype/4b411/build
mkdir -p "$b/stubs"
vita-elf-create -e "$p/kernel.yml" "$p/build-arm/network-linkcheck.elf" "$p/build-arm/kernel.velf"
vita-make-fself -c "$p/build-arm/kernel.velf" "$b/vt_resume_probe.skprx"
vita-elf-export k "$p/build-arm/network-linkcheck.elf" "$p/kernel.yml" "$b/exports.yml"
vita-libs-gen "$b/exports.yml" "$b/stubs"
make -s -C "$b/stubs"
# Child and reporter unchanged; import checks below use actual ELF stubs.
cp "$prior/background.elf" "$prior/eboot2.bin" "$b/"
sh "$p/build-helper.sh"
python3 prototype/resident-resume/package_probe.py 4b412
sh "$p/build-installer.sh"
sh prototype/4b412-rollback/build-installer.sh
echo MATCHED_CORE24_AND_ROLLBACK23_PASS
