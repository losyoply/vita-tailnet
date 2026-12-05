"""4b411: repair the retained DOWN read path and expose the actual failed gate.
No changes to transport, payload commit, reporter ABI or ownership authority.
"""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b410';p=r/'4b411';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
f=p/'native_probe.inc'
edit(f,'#include "../resident-resume/resume_plan.h"','#include "../resident-resume/resume_plan.h"\n#include "../resident-resume/resume_flag_read.h"')
edit(f,'static unsigned resume_native_stage;','static unsigned resume_native_stage,resume_native_read,resume_native_reason,resume_native_flags;\nunsigned vn_resume_detail(unsigned i){switch(i){case 0:return resume_native_stage;case 1:return resume_native_read;case 2:return resume_native_reason;case 3:return resume_native_flags;default:return 0;}}')
edit(f,'resume_native_stage=1;','resume_native_stage=1;resume_native_read=resume_native_reason=resume_native_flags=0;')
edit(f,'if(resident_read(&o->first,0,&x)||resident_read(&o->second,0,&y)||!x.valid||!y.valid)return 0;','''uint32_t expected=resume_flag_expected(initial_if.flags,f);
 resume_native_read=resident_read(&o->first,expected,&x);
 if(!resume_native_read)resume_native_read=resident_read(&o->second,expected,&y);
 resume_native_reason=rd_current.read_reason;resume_native_flags=(x.valid?1u:0u)|(y.valid?2u:0u)|((x.raw>UINT16_MAX)?4u:0u)|((y.raw>UINT16_MAX)?8u:0u);
 if(resume_native_read||!resume_flag_pair(&o->first,&o->second,&x,&y,f))return 0;''')
f=p/'kernel_probe.inc'
edit(f,'static uint32_t retry_wake_finished,repair_word,repair_event,repair_result,repair_started;','''static uint32_t retry_wake_finished,repair_word,repair_event,repair_result,repair_started;
static unsigned preflight_stage,preflight_owner,preflight_mail,preflight_samples;
extern unsigned vn_resume_detail(unsigned);
static unsigned owner_mask(void){return (!pid?1u:0u)|(get(&phase)!=DC_ACTIVE?2u:0u)|(get(&retiring)?4u:0u)|(get(&stop_req)?8u:0u)|(get(&ui_stop_epoch)?16u:0u)|(get(&command)!=DC_ARM?32u:0u)|(vpin_check(pid)?64u:0u)|(vpin_exit_observed()?128u:0u);}''')
edit(f,'if(!req)return 0;','if(!req){preflight_stage=4;return 0;}preflight_stage=5;')
edit(f,'if(vn_resume_observe(virt,&o)&&','preflight_samples++;if(vn_resume_observe(virt,&o)&&')
edit(f,'vt_sleep_refresh_end(req);return ok;','vt_sleep_refresh_end(req);if(ok)preflight_stage=6;return ok;')
edit(f,'sleep_retire_wait();uint32_t w=vt_sleep_event();','preflight_stage=1;preflight_samples=0;sleep_retire_wait();uint32_t w=vt_sleep_event();')
edit(f,'if(!virt||!repair_owner()||!rt_drained(&route_mail)||get(&service_busy)||!native_observation(w,0))goto done;','''preflight_stage=2;preflight_owner=owner_mask();preflight_mail=rm_state(&route_mail.live)|(rm_state(&route_mail.retire)<<8)|(get(&service_busy)?0x10000u:0u);
 if(!virt||!repair_owner()||!rt_drained(&route_mail)||get(&service_busy))goto done;
 preflight_stage=3;if(!native_observation(w,0))goto done;
 preflight_stage=7;''')
edit(f,'(void)cleanup_log("retained_repair_event",w);','''(void)cleanup_log("resume_preflight_stage",preflight_stage);(void)cleanup_log("resume_preflight_owner",preflight_owner);(void)cleanup_log("resume_preflight_mail",preflight_mail);(void)cleanup_log("resume_preflight_samples",preflight_samples);
 (void)cleanup_log("resume_native_stage",vn_resume_detail(0));(void)cleanup_log("resume_native_read",vn_resume_detail(1));(void)cleanup_log("resume_native_reason",vn_resume_detail(2));(void)cleanup_log("resume_native_flags",vn_resume_detail(3));
 (void)cleanup_log("resume_repair_lease",get(&repair_word));(void)cleanup_log("resume_commit_state",get(&commit_state));
 (void)cleanup_log("retained_repair_event",w);''')
# Initial READY report already includes a fresh authenticated flag sample.
# Do not discard it solely because the worker asks for a refresh. Every
# reader still requires a live request, same event and five-second freshness.
edit(p/'wake_kernel.c','if(ok){flags_at=0;__atomic_store_n(&refresh_tick','if(ok){__atomic_store_n(&refresh_tick')
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b410','4b411'))
print('RESUME_PREFLIGHT_GENERATED')
