"""Actual virtual MTU setter, after BG73's readback rejected 1500/1280.
Use the same descriptor service as the local Turbo reference. The
independent user-side readback must still prove 1280/1280 before routes.
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg74';g.mkdir(exist_ok=True)
for f in (p/'generated-bg73').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-73.txt','-74.txt'),('VT73-','VT74-'),('0x73,','0x74,'),('vt_attach_bg73.skprx','vt_attach_bg74.skprx'),('vt_event_bg73.suprx','vt_event_bg74.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
x=g/'attach.c';t=x.read_text();old=' record(fd,"services_present_mask",mask);';assert t.count(old)==1
t=t.replace(old,old+'''
 /* Attach defaults to 1500; D_MAX_MTU sets the ceiling only. Set actual
  * MTU via the owned descriptor service, before admin/alias/link changes.
  * No wlan0 ioctl, no pointer arithmetic on ifnet, no guessed setter. */
 if(rc||mask!=0x7f||!quiet()||!np_kernel_io()||!descriptor_owned(desc[0x0d],desc[D_ALLOC],desc[D_FREE],mac)||!source_ok(fd,"mtu_module_match",desc[D_MTU],nid))goto done;
 uint32_t mtu_fn=desc[D_MTU],cont0=desc[0x0d],a0=desc[D_ALLOC],f0=desc[D_FREE];
 if(!np_kernel_io()||!descriptor_owned(cont0,a0,f0,mac)||desc[D_MTU]!=mtu_fn||!record(fd,"mtu_set_attempt",1280))goto done;
 int mt=((int (*)(void *,uint32_t))(uintptr_t)mtu_fn)(desc,1280);
 if(!record(fd,"mtu_set_rc",mt)||mt||!np_kernel_io()||!descriptor_owned(cont0,a0,f0,mac)||desc[D_MTU]!=mtu_fn||!quiet())goto done;
''');x.write_text(t)
print('BG74_GENERATED: owned descriptor MTU service, strict 1280 readback')
