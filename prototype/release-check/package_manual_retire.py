"""Private matched stop/recycle candidate, not a live core updater."""
import hashlib,json,zipfile,zlib
from pathlib import Path
from package_release import P,OUT,sfo

b=P/'native-sleep-isolated/build-bg91-manual-retire'
u=P/'release-ui/build-service-cli-manual-retire'
base=P/'4b3a4/build'
def sha(x):return hashlib.sha256(x).hexdigest()

with zipfile.ZipFile(OUT/'VitaTailnet-v0.1.0-alpha-layout-v2.vpk') as old:
    files={n:old.read(n) for n in old.namelist()}
for name,path in {
    'eboot.bin':u/'parent-manual-retire.bin',
    'eboot2.bin':b/'child-manual-retire.bin',
    'vt_attach_bg91.skprx':b/'vt_attach_bg91.skprx',
    'vt_dynamic.skprx':b/'core/vt_dynamic.skprx',
    'vt_ui_restart_api.suprx':u/'vt_ui_restart_api.suprx',
}.items():
    files[name]=path.read_bytes()
    assert files[name][:4]==b'SCE\0',name
assert (len(files['vt_dynamic.skprx']),zlib.crc32(files['vt_dynamic.skprx']))==(111797,0x4e4c3c60)
assert (P/'4b390/build/boot_param.bin').read_bytes() in files['eboot.bin']
assert (base/'boot_param2.bin').read_bytes() in files['eboot2.bin']
for name in ('sce_sys/param.sfo','sce_sys/param2.sfo'):
    files[name]=sfo(files[name],{'APP_VER':'01.33'})
out=OUT/'VitaTailnet-Manual-Retire-TEST.vpk'
with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
    for n,data in sorted(files.items()):z.writestr(n,data)
with zipfile.ZipFile(out) as z:
    assert z.testzip() is None and set(z.namelist())==set(files)
    assert all(z.read(n)==data for n,data in files.items())
manifest={'status':'Private candidate; matched core upgrade and fresh boot required before hardware test; do not install over running resident', 'vpk_sha256':sha(out.read_bytes()),'files':{n:{'size':len(data),'sha256':sha(data)} for n,data in sorted(files.items())}}
out.with_suffix('.manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print('MANUAL_RETIRE_PACKAGE_PASS',out.name,out.stat().st_size,manifest['vpk_sha256'])
