"""Isolated successor to the frozen, hardware-accepted BG91+RC3 source.

No networking/route/epoch implementation is changed. Only archive previous
boot's exact owned fixture files before enrollment. Preserve old build.
"""
from pathlib import Path
import hashlib
import shutil

root = Path(__file__).resolve().parent.parent/'native-sleep-isolated'
base = root/'generated-bg91-login-rc3'
out = root/'generated-bg91-login-rc3-cold'
expected = {
 'launcher.c':'2f1da3f2dea16b3fca9486aefce3f418edb6770356e5a8aef1995468d01f0092',
 'io_wrap.c':'21552dbede3e39a7adeaf9d1e02c4c7b9fce8c5b5d87e81ee4b2256cce69e9fb',
 'pilot70-kernel.h':'117987432d64c6ac9860b4451713acf7f6151466de8af4239c41938921705c58',
 'thread_wrap.c':'81287bb9b9215067b8f3303f639e3d286075965e3ccba573f22ba0e199380fd6',
 'managed91-wake.h':'4e23711085e721283e8056069639cfa5c1e7449dbeda6cb67c8dab1cbddbc7f6',
}
for name,sha in expected.items():
    assert hashlib.sha256((base/name).read_bytes()).hexdigest()==sha,name
out.mkdir(exist_ok=True)
for f in base.iterdir():
    if f.is_file(): shutil.copyfile(f,out/f.name)
p=out/'launcher.c'; s=p.read_text(); old='#include "../../release-service/login-controller.h"'
assert s.count(old)==1
p.write_text(s.replace(old,'#define VT_LOGIN_COLD_PREPARE 1\n#include "../../release-service/cold-start-vita.h"\n#include "../../release-service/local-signout-vita.h"\n'+old))
for f in base.iterdir():
    if f.is_file() and f.name!='launcher.c': assert f.read_bytes()==(out/f.name).read_bytes(),f.name
print('BG91_COLD_GENERATED: only launcher preparation changed')
