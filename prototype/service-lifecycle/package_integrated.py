"""Package only the matched integrated development candidate.
Not an updater, not a physical acceptance result. Preserve prior releases.
"""
from pathlib import Path
import hashlib,json,re,sys,zipfile,zlib
p=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(p/'release-check'))
from package_release import sfo
b=p/'native-sleep-isolated/build-bg91-simple-owner';u=p/'release-ui/build-simple-owner-integrated';out=p.parent/'dist-private'
with zipfile.ZipFile(out/'VitaTailnet-v0.1.0-alpha-layout-v2.vpk') as z:
    files={n:z.read(n) for n in z.namelist()}
for name,path in {
    'eboot.bin':p/'service-lifecycle/build/parent-startup-guard.bin',
    'eboot2.bin':b/'clean/child-simple-owner.bin',
    'vt_attach_bg91.skprx':p/'service-lifecycle/build/vt_attach_bg91-nopin.skprx',
    'vt_event_bg91.suprx':b/'clean/vt_event_bg91.suprx',
    'vt_dynamic.skprx':b/'core/vt_dynamic.skprx',
    'vt_ui_restart_api.suprx':u/'clean/vt_ui_restart_api.suprx',
}.items():
    files[name]=path.read_bytes();assert files[name][:4]==b'SCE\0',name
meta=(p/'release-ui/simple-owner-payload.h').read_text()
for name,prefix in [('vt_dynamic.skprx','PAYLOAD')]:
    assert len(files[name])==int(re.search(rf'VT_{prefix}_SIZE (\d+)u',meta)[1])
    assert zlib.crc32(files[name])==int(re.search(rf'VT_{prefix}_CRC32 (0x[0-9a-f]+)u',meta)[1],16)
assert (p/'4b390/build/boot_param.bin').read_bytes() in files['eboot.bin']
assert (p/'4b3a4/build/boot_param2.bin').read_bytes() in files['eboot2.bin']
exports=(b/'clean/vt_event_stubs.yml').read_text()
assert 'VitaNativeOwnerKernel:' in exports and 'nid: 0x6d9578ae' in exports and 'vtNativeReleaseOwner: 0x6b8082e8' in exports
for name in ('sce_sys/param.sfo','sce_sys/param2.sfo'):files[name]=sfo(files[name],{'APP_VER':'01.37'})
target=out/'VitaTailnet-Simple-Owner-01.37-INTEGRATED-TEST.vpk'
baseline=out/'VitaTailnet-Simple-Owner-01.36-INTEGRATED-TEST.vpk'
with zipfile.ZipFile(baseline) as z:
    assert set(z.namelist())==set(files)
    changed={n for n in files if z.read(n)!=files[n]}
    assert changed=={'eboot.bin','sce_sys/param.sfo','sce_sys/param2.sfo'},changed
    print('BASELINE_DELTA_PASS',sorted(changed))
with zipfile.ZipFile(target,'w',zipfile.ZIP_DEFLATED) as z:
    for n,data in sorted(files.items()):z.writestr(n,data)
with zipfile.ZipFile(target) as z:
    assert z.testzip() is None and set(z.namelist())==set(files) and all(z.read(n)==v for n,v in files.items())
def sha(b):return hashlib.sha256(b).hexdigest()
manifest={'status':'01.36 owner lifecycle candidate plus bounded startup guard; NOT hardware accepted. Fresh boot needed after interrupted native startup; same matched core. Same-power recovery requires exact OS lifecycle and parked-route proof.', 'vpk_sha256':sha(target.read_bytes()),'files':{n:{'size':len(v),'sha256':sha(v)} for n,v in sorted(files.items())}}
target.with_suffix('.manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print('SIMPLE_OWNER_PACKAGE_PASS',target.name,target.stat().st_size,manifest['vpk_sha256'])
