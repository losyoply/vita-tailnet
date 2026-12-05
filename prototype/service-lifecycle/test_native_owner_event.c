#include <assert.h>
#include <stdio.h>
#include <string.h>
typedef int SceUID;
typedef struct { int unused; } SceProcEventInvokeParam1;
typedef struct { int unused; } SceProcEventInvokeParam2;
typedef struct {
 unsigned size;
 int (*create)(SceUID,SceProcEventInvokeParam2 *,int);
 int (*exit)(SceUID,SceProcEventInvokeParam1 *,int);
 int (*kill)(SceUID,SceProcEventInvokeParam1 *,int);
} SceProcEventHandler;
static const SceProcEventHandler *registered;
static int tid=11,register_fail,unregister_fail,reuse_during_unregister;
static int ksceKernelGetThreadId(void){return tid;}
static int ksceKernelRegisterProcEventHandler(const char *name,const SceProcEventHandler *h,int a){
 assert(!strcmp(name,"vt_native_owner")&&h->size==sizeof *h&&a==0&&!registered);
 if(register_fail)return -1;
 registered=h;return 1;
}
static int ksceKernelUnregisterProcEventHandler(int id){
 assert(id==1&&registered);
 if(unregister_fail)return -1;
 if(reuse_during_unregister)registered->create(101,0,0);
 registered=0;return 0;
}
#define VT_NATIVE_OWNER_EVENT_TEST
#include "native-owner-event.h"
static void reset(void){
 registered=0;tid=11;register_fail=unregister_fail=reuse_during_unregister=0;
 sl_owner_pid=sl_owner_dead=sl_owner_tid=sl_owner_reused=0;
 sl_owner_bound=sl_owner_poison=0;sl_events=-1;
}
int main(void){
 reset();assert(sl_register()==1&&sl_bind(101)&&sl_bind(101));
 assert(!sl_bind(102));tid=12;assert(!sl_bind(101));tid=11;
 registered->create(200,0,0);registered->kill(200,0,0);registered->exit(200,0,0);
 assert(!sl_dead()&&!sl_release_owner(101,11));
 puts("PASS live owner and unrelated app events");
 registered->exit(101,0,0);assert(sl_dead()&&!sl_reused()&&!sl_bind(101));
 assert(!sl_release_owner(101,12)&&!sl_release_owner(102,11));
 assert(sl_release_owner(101,11)&&!registered&&!sl_dead()&&!sl_owner_bound);
 tid=22;assert(sl_bind(202)&&sl_owner_tid==22&&!sl_dead());
 puts("PASS exact exit and clean replacement");
 reset();assert(sl_bind(101));registered->kill(101,0,0);
 assert(sl_dead()&&sl_owner_dead==101);registered->create(101,0,0);
 assert(sl_reused()&&!sl_release_owner(101,11)&&!sl_bind(102));
 puts("PASS reused PID is quarantined");
 reset();assert(sl_bind(101));registered->create(101,0,0);
 assert(sl_dead()&&sl_reused()&&!sl_release_owner(101,11));
 puts("PASS create without exit cannot prove death");
 reset();register_fail=1;assert(!sl_bind(101)&&!sl_owner_bound&&!sl_owner_pid);
 register_fail=0;assert(sl_bind(101));registered->exit(101,0,0);
 unregister_fail=1;assert(!sl_release_owner(101,11)&&sl_owner_bound&&sl_dead());
 unregister_fail=0;assert(sl_release_owner(101,11));
 puts("PASS registration failures fail closed");
 reset();assert(sl_bind(101));registered->exit(101,0,0);reuse_during_unregister=1;
 assert(!sl_release_owner(101,11)&&sl_owner_poison&&!sl_bind(102));
 puts("PASS reuse during unregistration is quarantined");
 reset();tid=-1;assert(!sl_bind(101)&&!sl_owner_bound&&!sl_owner_pid);
 puts("PASS invalid main thread");
 puts("NATIVE_OWNER_EVENT_HOST_PASS");return 0;
}
