"""Fix BG76 ACK-busy handling without weakening packet admission.
Bounded advisory mailbox handoff, memory-only packet trace in the worker
lock, retry only an uncommitted ACK (never resend encrypted data).
"""
from pathlib import Path
p=Path(__file__).resolve().parent.parent/'native-sleep-isolated'
g=p/'generated-bg77';g.mkdir(exist_ok=True)
for f in (p/'generated-bg76').iterdir():
    if f.is_file():
        t=f.read_text()
        for a,b in [('-76.txt','-77.txt'),('VT76-','VT77-'),('0x76,','0x77,'),('vt_attach_bg76.skprx','vt_attach_bg77.skprx'),('vt_event_bg76.suprx','vt_event_bg77.suprx')]:t=t.replace(a,b)
        (g/f.name).write_text(t)
def edit(f,a,b):
    x=g/f;t=x.read_text();assert t.count(a)==1,(f,a,t.count(a));x.write_text(t.replace(a,b))
edit('attach.c','static int record(SceUID fd,const char *k,uint32_t v){char b[64];unsigned n=field(b,k,v);return ksceIoWrite(fd,b,n)==(int)n;}','''#include "../../4b31b/trace.h"
static Trace p77_trace;
static SceUID p77_compact_fd=-1;
static int disk_record(SceUID fd,const char *k,uint32_t v){char b[64];unsigned n=field(b,k,v);return ksceIoWrite(fd,b,n)==(int)n;}
static int record(SceUID fd,const char *k,uint32_t v){return fd==p77_compact_fd?trace_add(&p77_trace,k,v):disk_record(fd,k,v);}
static int p77_trace_write(void *v,const char *k,uint32_t n){return disk_record(*(SceUID*)v,k,n);}
''')
edit('pilot70-kernel.h','static SceUID p69_pid;','''#include "../../release-service/mailbox-fair.h"
static MailboxFair p77_fair;
static unsigned p77_lock_busy,p77_phase_busy,p77_yields,p77_ack_busy;
static SceUID p69_pid;''')
edit('pilot70-kernel.h','if(!p69_enter()){rc=EAGAIN;goto done;}','if(!p69_enter()){__atomic_add_fetch(&p77_lock_busy,1,__ATOMIC_RELAXED);mf_collision(&p77_fair);rc=EAGAIN;goto done;}mf_acquired(&p77_fair);')
edit('pilot70-kernel.h','if(p69_state!=2){rc=EAGAIN;goto unlock;}','if(p69_state!=2){p77_phase_busy++;if(m.op==P71_ACK)p77_ack_busy++;rc=p69_state>=3?ESTALE:EAGAIN;goto unlock;}')
edit('pilot70-kernel.h','int ok=0;P69Native p={q,rx,ev,deq};','int ok=0;memset(&p77_trace,0,sizeof p77_trace);P69Native p={q,rx,ev,deq};')
edit('pilot70-kernel.h','  if(p69_enter()){\n   if(p69_state==1)', '  if(mf_skip(&p77_fair)){p77_yields++;ksceKernelDelayThread(10000);continue;}\n  if(p69_enter()){\n   if(p69_state==1)')
edit('pilot70-kernel.h','   if(p69_state==2&&dp_step(&p71_plane,i*10u))p69_state=4;','''   if(p69_state==2){p77_compact_fd=q->fd;int rc=dp_step(&p71_plane,ksceKernelGetSystemTimeWide()/1000ull);p77_compact_fd=-1;if(rc||p77_trace.fault)p69_state=4;}''')
edit('pilot70-kernel.h','&b,i*10u','&b,ksceKernelGetSystemTimeWide()/1000ull')
edit('pilot70-kernel.h',' record(q->fd,"stream_edge_fault",',' if(!trace_flush(&p77_trace,p77_trace_write,&q->fd))ok=0;record(q->fd,"stream_mailbox_lock_busy",__atomic_load_n(&p77_lock_busy,__ATOMIC_RELAXED));record(q->fd,"stream_mailbox_phase_busy",p77_phase_busy);record(q->fd,"stream_mailbox_ack_phase_busy",p77_ack_busy);record(q->fd,"stream_mailbox_yields",p77_yields);\n record(q->fd,"stream_edge_fault",')
edit('pilot70-user.h','int rc=EAGAIN;for(unsigned i=0;i<100&&pilot_epoch();i++){rc=pilot_cmd(op);if(rc!=EAGAIN)break;sceKernelDelayThread(10000);}return rc;','int rc=EAGAIN;uint64_t start=sceKernelGetSystemTimeWide();for(unsigned i=0;i<1000&&pilot_epoch()&&sceKernelGetSystemTimeWide()-start<5000000ull;i++){rc=pilot_cmd(op);if(rc!=EAGAIN)break;sceKernelDelayThread(3000u+(i%5u)*1700u);}return rc;')
edit('pilot70-user.h','int rc=pilot_cmd_wait(P71_ACK);if(rc)record(pilot_log,"stream_ack_error",rc);return rc?-1:0;','int rc=pilot_cmd(P71_ACK);if(rc==EAGAIN)return 1;if(rc)record(pilot_log,"stream_ack_error",rc);return rc?-1:0;')
edit('CMakeLists.txt','/../release-trace76.a','/../release-fair77.a')
print('BG77_GENERATED: bounded ACK retry, fair mailbox, compact native trace')
