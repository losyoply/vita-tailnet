"""Matched unified-directory alpha candidate; no historical sample assets."""
import hashlib
import json
import zipfile
from package_release import P, OUT, sfo
from generate_release_assets import assets

def sha(b): return hashlib.sha256(b).hexdigest()

def main():
    b=P/'native-sleep-isolated/build-bg91-layout-v2'
    p=P/'release-ui/build-release-parent-layout-v2'
    old=json.loads((OUT/'VitaTailnet-v0.1.0-alpha-release-candidate.manifest.json').read_text())
    inputs={
        'eboot.bin':p/'parent-layout-v2.bin',
        'eboot2.bin':b/'child-layout-v2.bin',
        'vt_attach_bg91.skprx':b/'vt_attach_bg91.skprx',
        'vt_event_bg91.suprx':b/'vt_event_bg91.suprx',
        'vt_ui_core_api.suprx':P/'release-ui/build-release-parent-rc3/vt_ui_core_api.suprx',
        'vt_dynamic.skprx':P/'4b413/build/vt_dynamic.skprx',
        'vt_wake_reporter.suprx':P/'4b413/build/vt_wake_reporter.suprx',
    }
    expected={'eboot.bin':'741b9b5ccc62660c6fc74fc0660e60095c96483eebc328d2ee70827523d65640','eboot2.bin':'c4f32b741a024b7018716e49a76e195e750e5818247cc3ec707b9c8023c72945','vt_attach_bg91.skprx':'4ad2fc2eb0cf01b0c9cbab41642972e02eba254294df819d122bcdf80ce48b32'}
    files={n:f.read_bytes() for n,f in inputs.items()}
    for n,data in files.items():
        assert data[:4]==b'SCE\0' and sha(data)==expected.get(n,old['files'][n]['sha256']),n
    base=P/'4b3a4/build'
    assert (P/'4b390/build/boot_param.bin').read_bytes() in files['eboot.bin']
    assert (base/'boot_param2.bin').read_bytes() in files['eboot2.bin']
    files.update(assets())
    files['sce_sys/param.sfo']=sfo((base/'param.sfo').read_bytes(),{'APP_VER':'01.32','TITLE':'Vita Tailnet Alpha','STITLE':'Vita Tailnet'})
    files['sce_sys/param2.sfo']=sfo((base/'param2.sfo').read_bytes(),{'APP_VER':'01.32','TITLE':'Vita Tailnet Service','STITLE':'Vita Tailnet BG'})
    assert set(files)==set(old['files'])
    assert b'VTBG00003\0' in files['sce_sys/param.sfo'] and b'has_bg=1\0' in files['sce_sys/param.sfo']
    assert b'VTBG00004\0' in files['sce_sys/param2.sfo'] and b'VTBG00003\0' in files['sce_sys/param2.sfo']
    out=OUT/'VitaTailnet-v0.1.0-alpha-layout-v2.vpk'
    with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
        for n,data in sorted(files.items()):
            zi=zipfile.ZipInfo(n,(2026,12,5,0,0,0));zi.compress_type=zipfile.ZIP_DEFLATED;z.writestr(zi,data)
    with zipfile.ZipFile(out) as z:
        assert z.testzip() is None and set(z.namelist())==set(files)
        assert all(z.read(n)==data for n,data in files.items())
    manifest={'status':'Private candidate: unified layout, first hardware migration pending','vpk_sha256':sha(out.read_bytes()),'files':{n:{'size':len(data),'sha256':sha(data)} for n,data in sorted(files.items())}}
    out.with_suffix('.manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print('LAYOUT_V2_PACKAGE_PASS',out.name,out.stat().st_size,manifest['vpk_sha256'])

if __name__=='__main__':main()
