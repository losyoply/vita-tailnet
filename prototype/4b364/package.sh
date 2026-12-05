#!/bin/sh
# Build V1t. Old kernel can be audited before the user explicitly confirms
# installation. No rearm or firmware queue completion claim.
set -eu
p=prototype/4b364; b=$p/build; g=$p/generated; o=$p/build-arm; d=prototype/4b363/build-arm; u=prototype/4b360/build-arm; q=prototype/4b362/generated
mkdir -p "$g" "$o/stubs" "$b"
python3 - "$g" "$q" "$d" <<'PY'
from pathlib import Path
import sys,hashlib
g,q,d=map(Path,sys.argv[1:]);assert hashlib.sha256((d/'resident-diag.elf').read_bytes()).hexdigest()=='e2d276225b46a942c8681c0c0eba59c875a1677086ed73d3333b0b6914161492'
for n in ('kernel.yml','helper.yml'):(g/n).write_text((q/n).read_text().replace('VitaTailnetDrainHelper','VitaTailnetDiagHelper').replace('VitaTailnetDrain','VitaTailnetResidentDiag'))
inst=(q/'install.h').read_text().replace('v1s','v1t');assert inst.count(',VT_TARGET};')==1
(g/'install.h').write_text(inst.replace(',VT_TARGET};',',"ur0:tai/vt-tailnet-native-v1s.skprx",VT_TARGET};'))
inst=(q/'installer.c').read_text().replace('V1s','V1t');marker=' psvDebugScreenPrintf("Install V1t kernel'
assert inst.count(marker)==1
inst=inst.replace(marker,''' /* Query the existing interface before any kernel or config write. */
 extern int vt_os_audit(char *,size_t);
 char audit[512]={0};int ar=vt_os_audit(audit,sizeof audit);
 if(ar>0){psvDebugScreenPrintf("Existing network (read-only):\\n%s\\n",audit);
  if(rd(NULL,"ux0:data/vt-resident-os-v1t.txt",scratch,sizeof scratch,&z)==1){if(create(NULL,"ux0:data/vt-resident-os-v1t.txt",audit,(size_t)ar))psvDebugScreenPrintf("Audit log write failed.\\n");}
  else psvDebugScreenPrintf("Existing audit log preserved.\\n");
 }else psvDebugScreenPrintf("Audit unavailable.\\n");
'''+marker)
(g/'installer.c').write_text(inst);(g/'test_install.c').write_text((q/'test_install.c').read_text().replace('v1q','v1s'))
PY
vita-elf-create -e "$g/kernel.yml" "$d/resident-diag.elf" "$o/resident.velf"
vita-make-fself -c "$o/resident.velf" "$b/vt_dynamic.skprx"
vita-elf-export k "$d/resident-diag.elf" "$g/kernel.yml" "$o/exports.yml"
vita-libs-gen "$o/exports.yml" "$o/stubs"; make -C "$o/stubs" -j2 >/dev/null
arm-vita-eabi-gcc -nostartfiles -Wl,-q -Wl,-e,module_start "$u/helper.o" "$u/vita_host_route.o" "$u/vita_dynamic_alias.o" prototype/4b348/build-arm/user.o "$o/stubs/libVitaTailnetResidentDiag_stub.a" -lSceNetPs_stub -lSceLibKernel_stub -o "$o/helper.elf"
vita-elf-create -e "$g/helper.yml" "$o/helper.elf" "$o/helper.velf"; vita-make-fself -c "$o/helper.velf" "$b/vt_dynamic_user.suprx"
export PATH="$CARGO_HOME/bin:$PATH"
(cd prototype/4a; cargo +nightly-2026-06-01 vita build eboot -p vt-slim-probe --bin vt-netmap-foreground --features native-resident-diag --release --offline --locked)
cp prototype/4a/target/armv7-sony-vita-newlibeabihf/release/vt-netmap-foreground.self "$b/control.self"
python3 - "$b" <<'PY'
import sys,zlib
from pathlib import Path
p=Path(sys.argv[1]);k=(p/'vt_dynamic.skprx').read_bytes();(p/'payload_meta.h').write_text(f'#define VT_PAYLOAD_SIZE {len(k)}u\n#define VT_PAYLOAD_CRC32 0x{zlib.crc32(k):08x}u\n')
PY
sample="$VITASDK/share/gcc-arm-vita-eabi/samples/common"
arm-vita-eabi-gcc -std=gnu11 -O2 -Wall -Wextra -Werror -I "$sample" -I "$b" -c "$g/installer.c" -o "$o/installer.o"
arm-vita-eabi-gcc -std=gnu11 -O2 -Wall -Wextra -Werror -c "$p/os_audit.c" -o "$o/os_audit.o"
arm-vita-eabi-gcc -O2 -I "$sample" -c "$sample/debugScreen.c" -o "$o/screen.o"
arm-vita-eabi-gcc -Wl,-q -Wl,-z,nocopyreloc "$o/installer.o" "$o/os_audit.o" "$o/screen.o" -lSceNetPs_stub -lSceDisplay_stub -lSceCtrl_stub -lSceIofilemgr_stub -lSceLibKernel_stub -lSceAppMgr_stub -o "$o/installer.elf"
arm-vita-eabi-readelf -r "$o/installer.elf" > "$o/relocations.txt"; grep -q R_ARM_THM_MOVW_AB "$o/relocations.txt"; grep -q R_ARM_THM_MOVT_AB "$o/relocations.txt"
vita-elf-create "$o/installer.elf" "$o/installer.velf"; vita-make-fself "$o/installer.velf" "$b/eboot.bin"
vita-mksfoex -s TITLE_ID=VTNM00002 -s APP_VER=01.20 -s VERSION=01.20 "Vita Tailnet Installer" "$b/param.sfo"
vita-pack-vpk -s "$b/param.sfo" -b "$b/eboot.bin" -a "$b/control.self=control.self" -a "$b/vt_dynamic.skprx=vt_dynamic.skprx" -a "$b/vt_dynamic_user.suprx=vt_dynamic_user.suprx" "$b/vita-tailnet-installer-v1t.vpk"
python3 - "$b" <<'PY'
import sys,zipfile,hashlib
from pathlib import Path
b=Path(sys.argv[1]);p=b/'vita-tailnet-installer-v1t.vpk'
with zipfile.ZipFile(p) as z:
 assert z.testzip() is None and set(z.namelist())=={'eboot.bin','sce_sys/param.sfo','control.self','vt_dynamic.skprx','vt_dynamic_user.suprx'}
 for n in ('eboot.bin','control.self','vt_dynamic.skprx','vt_dynamic_user.suprx'):assert z.read(n)==(b/n).read_bytes()
print('VPK_PASS',p.stat().st_size,hashlib.sha256(p.read_bytes()).hexdigest())
PY
