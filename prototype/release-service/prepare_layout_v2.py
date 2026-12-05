"""Make a matched path-only successor to BG91+RC3 cold/signout.
Retain the accepted binaries and their old source-generation paths.
"""
from pathlib import Path
import shutil
import re

r=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
src=r/'generated-bg91-login-rc3-cold'
dst=r/'generated-bg91-layout-v2'
dst.mkdir(exist_ok=True)
for p in src.iterdir():
    if p.is_file(): shutil.copyfile(p,dst/p.name)
p=dst/'attach-contract.h';s=p.read_text()
s,n=re.subn(r'"ux0:data/(vita-tailnet-[^"\n]+-91\.txt)"',r'VT_RUNTIME("\1")',s)
assert n==17,n
s=s.replace('#include <stdint.h>','#include <stdint.h>\n#include "../../release-ui/data-layout.h"')
p.write_text(s)
p=dst/'io_wrap.c';s=p.read_text();old='"ux0:data/vita-tailnet-abort-93.txt"';assert s.count(old)==1
p.write_text(s.replace(old,'"ux0:data/VitaTailnet/runtime/vita-tailnet-abort-93.txt"'))
p=dst/'CMakeLists.txt';s=p.read_text();assert 'release-login-rc3.a' in s
p.write_text(s.replace('release-login-rc3.a','release-login-layout-v2.a').replace('set(CMAKE_C_STANDARD 99)','set(CMAKE_C_STANDARD 99)\nadd_compile_definitions(VT_LAYOUT_V2=1)'))
for f in src.iterdir():
    if f.is_file() and f.name not in {'CMakeLists.txt','attach-contract.h','io_wrap.c'}: assert f.read_bytes()==(dst/f.name).read_bytes(),f.name
print('LAYOUT_V2_GENERATED')
