"""Compile retained alias/route repair against real Vita adapters.
No deployment or resume commit; exclusive pause lease required by caller.
"""
from pathlib import Path
import shutil
r=Path(__file__).resolve().parent.parent;b=r/'4b40a';p=r/'4b40c';g=p/'generated';g.mkdir(parents=True,exist_ok=True)
for f in (b/'generated').iterdir():
    if f.is_file():shutil.copy2(f,g/f.name)
for f in b.iterdir():
    if f.is_file() and f.suffix in ('.c','.h','.inc','.yml','.sh'):shutil.copy2(f,p/f.name)
def edit(path,old,new):
    s=path.read_text();assert s.count(old)==1,(path,old);path.write_text(s.replace(old,new))
f=g/'vita_host_route.c'
with f.open('a') as out:out.write('''
/* Read-only classification of a previously installed /32. A positive
 * fallback is the only proof of absence; ambiguous reads never add. */
#include "../../resident-resume/retain_repair.h"
unsigned vt_host_route_resume_state(HRVita *t){
 if(!t||t->state!=HR_LIVE||!hr_valid(&t->spec))return RP_UNKNOWN;
 if(observed(t))return RP_EXACT;
 return fallback(t)?RP_MISSING:RP_UNKNOWN;
}
int vt_host_route_resume_add(HRVita *t,int (*lease)(void *),void *ctx){
 if(!lease||!lease(ctx)||!guard(t,0)||vt_host_route_resume_state(t)!=RP_MISSING||!lease(ctx)||!guard(t,0)||t->seq==UINT32_MAX)return 0;
 t->state=HR_PENDING;int rc=message(&t->spec,HR_ADD,++t->seq);
 if(!lease(ctx)||!guard(t,0)||!baseline(t)){t->state=HR_UNCERTAIN;return 0;}
 Detail fresh={0};
 if(!rc&&query(t,t->spec.peer,0,"other0",&fresh)&&hr_exact(&t->spec,&fresh)&&mr_same(&t->installed,&fresh)&&lease(ctx)&&guard(t,0)){t->state=HR_LIVE;return 1;}
 t->state=HR_UNCERTAIN;return 0;
}
''')
f=g/'vita_dynamic_alias.c'
with f.open('a') as out:out.write('''
/* Existing owner only. Never remove the alias or create a new interface.
 * The caller must hold a kernel-issued pause lease that is revoked on
 * power generation change, stop, or owner loss. It is checked on every
 * operation; the old DA_LIVE state is preserved on success. */
#include "../../resident-resume/retain_repair.h"
extern unsigned vt_host_route_resume_state(HRVita *);
extern int vt_host_route_resume_add(HRVita *,int (*)(void *),void *);
typedef struct { DAVita *a;uint32_t wake;int (*authorized)(uint32_t); } RetainContext;
static int retain_lease(void *v){RetainContext *c=v;return c->a&&c->authorized&&c->authorized(c->wake)&&c->a->phase==DA_LIVE&&owner(c->a,0);}
static unsigned retain_iface(void *v){
 RetainContext *c=v;DAVita *a=c->a;uint32_t fl=0;
 if(!retain_lease(v)||fresh(a,1)!=a->route.spec.virt||address(a)!=1||!broadcast_ok(a)||flags(a,"other0",&fl)||!retain_lease(v))return RP_UNKNOWN;
 if((fl&0x41u)==0x41u&&!((fl^a->initial_flags)&~VI_OPERATIONAL))return RP_EXACT;
 return vi_down_verified(a->initial_flags,fl)?RP_MISSING:RP_UNKNOWN;
}
static unsigned retain_route(void *v,unsigned i){RetainContext *c=v;return retain_lease(v)&&i<c->a->routes.count?vt_host_route_resume_state(&c->a->routes.entries[i]):RP_UNKNOWN;}
static int retain_enable(void *v){
 RetainContext *c=v;DAVita *a=c->a;uint32_t fl=0;
 if(retain_iface(v)!=RP_MISSING||flags(a,"other0",&fl)||!vi_down_verified(a->initial_flags,fl)||!retain_lease(v))return 0;
 Req q;req(&q,"other0");q.u.flags=(uint16_t)(fl|VI_UP);
 return !sceNetSyscallIoctl(a->fd,UP,&q)&&retain_lease(v);
}
static int retain_add(void *v,unsigned i){RetainContext *c=v;return retain_lease(v)&&i<c->a->routes.count&&vt_host_route_resume_add(&c->a->routes.entries[i],retain_lease,v);}
unsigned da_resume_retained(DAVita *a,uint32_t wake,int (*authorized)(uint32_t)){
 if(!a||!authorized||(wake&3u)!=2u)return RP_FAILED;
 RetainContext c={a,wake,authorized};RetainRepair o={&c,retain_lease,retain_iface,retain_route,retain_enable,retain_add};
 return rp_reconcile(&o,a->routes.count);
}
''')
edit(g/'dynamic_alias.h','#endif','unsigned da_resume_retained(DAVita *,uint32_t,int (*)(uint32_t));\n#endif')
for name in ('build-arm.sh','link-arm.sh','relink-child.sh','build-helper.sh'):
    f=p/name;f.write_text(f.read_text().replace('4b40a','4b40c'))
edit(p/'build-helper.sh','"$core/build-arm/vita_host_route.o"','"$p/build-arm/vita_host_route.o"')
print('RETAINED_NETWORK_REPAIR_GENERATED')
