"""Actual kernel/user channel reconciliation; no deployment or payload grant."""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b40e';p=r/'4b40f';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
for name,inc in [('channel','channel_resume_kernel'),('user','channel_resume_user')]:
    with (g/(name+'.c')).open('a') as f:f.write('\n#include "../../resident-resume/'+inc+'.inc"\n')
edit(g/'channel.h','#endif','#include "../../resident-resume/channel_resume.h"\nint ch_resume_sync(Channel *,GManager *,const struct vr_plan *,CHIdentity,uint64_t,uint32_t,ChannelResume *);\n#endif')
edit(g/'user.h','#endif','#include "../../resident-resume/channel_resume.h"\nint u_resume_sync(UPump *,const ChannelResume *,uint32_t,uint64_t);\n#endif')
# Reuse the existing life mutex and owner verification. This entry is
# internal to the worker, not a user syscall and cannot reopen payload.
with (g/'vita-life.c').open('a') as f:f.write('''
int vl_resume_sync(uint32_t wake,ChannelResume *out){
 if(!out||!vt_sleep_inspect()||vt_sleep_live())return ESTALE;
 if(!take_lock())return EBUSY;
 int rc=checked();if(!rc&&life.state!=ML_BOUND)rc=ESTALE;
 if(!rc)rc=ch_resume_sync(&life.channel,life.g,life.r,observed(),now_ms(),wake,out);
 rc=finish(rc);if(rc||vl_stopped()){explicit_bzero(out,sizeof *out);return rc?rc:ESTALE;}return 0;
}
''')
# Host test uses real WireGuard, same channel and user pump as ARM build.
s=(r/'4b389/test_pipeline.c').read_text().replace('../../4b384/network_plan.h','../4b384/network_plan.h')
assert s.count('int main(void){')==1
s=s.replace('int main(void){','''static void resume_boundary(void){
 ChannelResume r={0};uint8_t wire[148]={1};
 /* Model a successful PUT whose completion was not seen by userland. */
 CHRecord m={.abi=CH_ABI,.op=CH_PUT,.seq=up.lane[0].put,.len=sizeof wire,.lease=up.lease,.epoch=up.epoch,.owner=up.owner};
 memcpy(m.nonce,up.nonce,16);memcpy(m.key,up.keys[0],32);memcpy(m.bytes,wire,sizeof wire);
 assert(!ml_exchange(&ml,owner,&m,sizeof m,&cp,now));
 up.lane[0].rx.len=sizeof wire;up.lane[0].tx.len=sizeof wire;
 uint64_t epoch=gm.epoch,lease=gm.lease;
 assert(ch_resume_sync(&ml.channel,&gm,&route,(CHIdentity){99,7,1},now,6,&r)==ESTALE);
 assert(!ch_resume_sync(&ml.channel,&gm,&route,owner,now,6,&r));
 assert(r.put[0]==up.lane[0].put+1&&gm.epoch==epoch&&gm.lease==lease);
 assert(!ml.channel.peer[0].rx.count&&!ml.channel.peer[0].tx.count&&gm.active);
 ChannelResume wrong=r;wrong.owner++;assert(u_resume_sync(&up,&wrong,6,now)==U_ERR);
 assert(u_resume_sync(&up,&r,10,now)==U_ERR);
 assert(!u_resume_sync(&up,&r,6,now));assert(up.lane[0].put==r.put[0]&&!up.lane[0].rx.len&&!up.lane[0].tx.len);
 /* Previously accepted PUT cannot be accepted twice. */
 assert(ml_exchange(&ml,owner,&m,sizeof m,&cp,now)==EINVAL);
}
int main(void){''')
s=s.replace('  for(unsigned k=0;k<20;k++){','  for(unsigned k=0;k<20;k++){\n   if(k==10)resume_boundary();')
s=s.replace('FIVE_PIPELINE_PASS','RETAINED_CHANNEL_PIPELINE_PASS')
(p/'test_pipeline.c').write_text(s)
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b40e','4b40f'))
edit(p/'build-helper.sh','"$core/build-arm/user.o"','"$p/build-arm/user.o"')
print('CHANNEL_RESUME_GENERATED')
