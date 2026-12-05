"""Reassemble the current alpha candidate without any historical VPK.

The manifest pins the current matched artifacts. Do not silently update it
after an unrelated rebuild. The source tree still contains shared prototype
headers used by the verified build.
"""
from pathlib import Path
import hashlib
import json
import struct
import zipfile
from generate_release_assets import assets

P = Path(__file__).resolve().parent.parent
OUT = P.parent / 'dist-private'


def sfo(raw, changes):
    b = bytearray(raw)
    magic, _, keys, data, n = struct.unpack_from('<5I', b)
    assert magic == 0x46535000
    seen = set()
    for i in range(n):
        off, fmt, length, cap, pos = struct.unpack_from('<HHIII', b, 20+16*i)
        key = b[keys+off:].split(b'\0', 1)[0].decode('ascii')
        if key in changes:
            value = changes[key].encode('ascii') + b'\0'
            assert fmt == 516 and len(value) <= cap
            b[data+pos:data+pos+cap] = value.ljust(cap, b'\0')
            struct.pack_into('<I', b, 20+16*i+4, len(value))
            seen.add(key)
    assert seen == set(changes)
    return bytes(b)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    out = OUT/'VitaTailnet-v0.1.0-alpha-release-candidate.vpk'
    manifest = json.loads(out.with_suffix('.manifest.json').read_text())
    inputs = {
        'eboot.bin': P/'release-ui/build-release-parent-signout/parent-rc3-signout.bin',
        'eboot2.bin': P/'native-sleep-isolated/build-bg91-login-rc3-cold/child-rc3-bg91-signout.bin',
        'vt_attach_bg91.skprx': P/'native-sleep-isolated/build-bg91-login-rc3/vt_attach_bg91.skprx',
        'vt_event_bg91.suprx': P/'native-sleep-isolated/build-bg91-login-rc3/vt_event_bg91.suprx',
        'vt_ui_core_api.suprx': P/'release-ui/build-release-parent-rc3/vt_ui_core_api.suprx',
        'vt_dynamic.skprx': P/'4b413/build/vt_dynamic.skprx',
        'vt_wake_reporter.suprx': P/'4b413/build/vt_wake_reporter.suprx',
    }
    files = {name:path.read_bytes() for name,path in inputs.items()}
    assert all(b.startswith(b'SCE\0') for b in files.values())
    base = P/'4b3a4/build'
    assert (P/'4b390/build/boot_param.bin').read_bytes() in files['eboot.bin']
    assert (base/'boot_param2.bin').read_bytes() in files['eboot2.bin']
    files.update(assets())
    files['sce_sys/param.sfo'] = sfo((base/'param.sfo').read_bytes(),{'APP_VER':'01.31','TITLE':'Vita Tailnet Alpha','STITLE':'Vita Tailnet'})
    files['sce_sys/param2.sfo'] = sfo((base/'param2.sfo').read_bytes(),{'APP_VER':'01.31','TITLE':'Vita Tailnet Service','STITLE':'Vita Tailnet BG'})
    assert set(files)==set(manifest['files'])
    assert all(sha(b)==manifest['files'][n]['sha256'] and len(b)==manifest['files'][n]['size'] for n,b in files.items())
    from io import BytesIO
    mem=BytesIO()
    with zipfile.ZipFile(mem,'w',zipfile.ZIP_DEFLATED) as z:
        for n,b in sorted(files.items()):
            zi=zipfile.ZipInfo(n,(2026,12,5,0,0,0));zi.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(zi,b)
    blob=mem.getvalue()
    assert sha(blob)==manifest['vpk_sha256'],'candidate byte mismatch'
    if out.exists():
        assert out.read_bytes()==blob,'existing candidate mismatch'
    else:
        out.write_bytes(blob)
    print('RELEASE_REBUILD_IDENTICAL',len(blob),sha(blob))


if __name__=='__main__': main()
