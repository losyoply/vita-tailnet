/* One manual launch only. Deliberately NEVER stop/unload the module. */
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/threadmgr.h>
#include <psp2/net/net.h>
#include <psp2/net/net_syscalls.h>
#include <taihen.h>
#include <psp2/kernel/modulemgr.h>
#include <psp2/appmgr.h>
#include "../supervisor66.h"
extern int vtWakeGate(void),vtBackgroundHandoff(unsigned,unsigned),vtBackgroundShouldStop(void);
static BG66 supervisor;
static int shell_ready=-1;
#define NP_IDENTITY65 1
#include "../probe.h"
#include "../pilot69-api.h"
int (*pilot_call)(void *,unsigned);
static NativeEventAPI nap;
static int resume_abort,control_retired;
#include <string.h>
#include <stdio.h>
#include "attach-contract.h"
#include "index-list.h"
static int record(SceUID fd,const char *k,uint32_t v){char b[64];unsigned n=field(b,k,v);return sceIoWrite(fd,b,n)==(int)n;}
#include "../../release-service/managed93-vita.h"
#include "fresh_peer78.h"
/* Only the previously successful flags ioctl is used. */
typedef struct {char name[16];union{uint16_t flags;uint32_t value;uint8_t bytes[16];}u;} IfReq;
typedef char req_size[(sizeof(IfReq)==32)?1:-1];
#define FLAGS 0xc0206911u
static int query(int s,const char *name,unsigned cmd,uint32_t *value){IfReq r;memset(&r,0,sizeof r);memcpy(r.name,name,strlen(name));int rc=sceNetSyscallIoctl(s,cmd,&r);*value=rc<0?0:cmd==FLAGS?r.u.flags:r.u.value;return rc;}
static unsigned snapshot(SceUID fd,int s,const char *prefix){unsigned mask=0;for(unsigned i=0;i<8;i++){char name[]="other0",label[]="before_other0_rc";name[5]='0'+i;memcpy(label,prefix,6);label[12]='0'+i;uint32_t v=0;int rc=query(s,name,FLAGS,&v);record(fd,label,rc);if(rc>=0)mask|=1u<<i;}return mask;}
static int report_ready(void){char b[512];SceUID fd=sceIoOpen(REPORT,SCE_O_RDONLY,0);if(fd<0)return 0;int n=sceIoRead(fd,b,sizeof b-1);sceIoClose(fd);if(n<=0)return 0;b[n]=0;return strstr(b,"\nattach_result=0x00000000\n")&&strstr(b,"\ncomplete=0x00000001\n");}
static Buffer base __attribute__((aligned(16))),again __attribute__((aligned(16))),post __attribute__((aligned(16))),repeat __attribute__((aligned(16)));
static int fetch(SceUID fd,Buffer *b,const char *rc_key,const char *guard_key){prepare(b);int r=sceNetSyscallGetIfList(b->data,COUNT);record(fd,rc_key,r);record(fd,guard_key,intact(b));return valid(b,r)?r:-1;}
static void route_log(SceUID fd,const char *label,const char *key,unsigned v){char b[40];snprintf(b,sizeof b,"%.12s_%.20s",label,key);record(fd,b,v);}
static int route_query(SceUID fd,int s,unsigned loop,uint32_t seq,const char *label,RouteObs *obs){
 uint8_t msg[RH+32] __attribute__((aligned(4))),reply[RCAP] __attribute__((aligned(4)));unsigned len=request(msg,loop,seq);SceNetIovec iov={msg,len};SceNetMsghdr mh={0};mh.msg_iov=&iov;mh.msg_iovlen=1;
 int rc=sceNetSyscallSendmsg(s,&mh,SCE_NET_MSG_DONTWAIT);route_log(fd,label,"send_rc",rc);if(rc!=(int)len)return 0;
 int status=0;for(unsigned i=0;i<24;i++){memset(reply,0,sizeof reply);memset(&mh,0,sizeof mh);iov.iov_base=reply;iov.iov_len=sizeof reply;mh.msg_iov=&iov;mh.msg_iovlen=1;rc=sceNetSyscallRecvmsg(s,&mh,SCE_NET_MSG_DONTWAIT);if(rc==-35||rc==0){sceKernelDelayThread(1000);continue;}if(rc<0||rc>(int)sizeof reply)break;status=parse_reply(reply,rc,seq,loop?"lo0":"wlan0",obs);if(status)break;}
 route_log(fd,label,"recv_rc",rc);route_log(fd,label,"parse_status",status);if(status!=1)return 0;
 route_log(fd,label,"header_index",obs->index);route_log(fd,label,"link_index",obs->link_index);route_log(fd,label,"name_match",obs->name_match);return 1;
}
static int route_baseline(SceUID fd,int after,unsigned *lo,unsigned *wi){int s=sceNetSyscallSocket("vt_netio27",17,SCE_NET_SOCK_RAW,0);record(fd,after?"after_route_socket":"before_route_socket",s);if(s<0)return 0;
 uint32_t seq=after?0x56542710:0x56542700;RouteObs a={0},b={0},c={0},d={0};int ok=route_query(fd,s,1,seq+1,after?"al1":"bl1",&a)&&route_query(fd,s,1,seq+2,after?"al2":"bl2",&b)&&route_query(fd,s,0,seq+3,after?"aw1":"bw1",&c)&&route_query(fd,s,0,seq+4,after?"aw2":"bw2",&d)&&corroborated(&a,&b)&&corroborated(&c,&d)&&a.index!=c.index&&a.pid==c.pid;sceNetSyscallClose(s);if(ok){*lo=a.index;*wi=c.index;}return ok;
}
static void correlate(SceUID fd,int n,int an,int bn){
 int i=added_other0(&base,n,&post,an),j=added_other0(&base,n,&repeat,bn);record(fd,"new_list_slot",i);record(fd,"repeat_list_slot",j);
 if(i<0||j<0||!stable_names(&post,an,&repeat,bn)){record(fd,"list_identity",0);return;}
 const uint8_t *a=row(&post,i),*b=row(&repeat,j),mac[6]={2,0x56,0x54,0x91,1,1};int m=unique_mac(a,mac),k=unique_mac(b,mac);record(fd,"mac_offset",m);record(fd,"repeat_mac_offset",k);record(fd,"list_identity",m==0x50&&k==0x50);
 /* These are candidates only. No raw record or unrelated identifiers written. */
 record(fd,"other_word_058",word(a+0x58));record(fd,"other_word_05c",word(a+0x5c));record(fd,"repeat_word_058",word(b+0x58));record(fd,"repeat_word_05c",word(b+0x5c));
 int w=locate(&base,n,"wlan0"),x=locate(&post,an,"wlan0"),y=locate(&repeat,bn,"wlan0");if(w>=0&&x>=0&&y>=0){record(fd,"wifi_058_unchanged",word(row(&base,w)+0x58)==word(row(&post,x)+0x58)&&word(row(&post,x)+0x58)==word(row(&repeat,y)+0x58));record(fd,"wifi_05c_unchanged",word(row(&base,w)+0x5c)==word(row(&post,x)+0x5c)&&word(row(&post,x)+0x5c)==word(row(&repeat,y)+0x5c));}
}
static int alloc_report_ready(void){static char b[16384];SceUID fd=sceIoOpen(ALLOC_REPORT,SCE_O_RDONLY,0);if(fd<0)return 0;int n=sceIoRead(fd,b,sizeof b-1);sceIoClose(fd);if(n<=0)return 0;b[n]=0;if(!strstr(b,"\nalloc_complete=0x00000001\n"))return 0;return strstr(b,"\ntotal_completed=0x00000002\n")&&strstr(b,"\ncontrol_completed=0x00000001\n")&&strstr(b,"\npair_disjoint=0x00000001\n")&&strstr(b,"\npair_type_gate=0x00000001\n")&&strstr(b,"\nretained_identity_gate=0x00000001\n")&&strstr(b,"\npayload_cleared=0x00000001\n")&&strstr(b,"\nsmall_pattern_match=0x00000001\n")&&strstr(b,"\nlarge_pattern_match=0x00000001\n")&&strstr(b,"\nmetadata_unchanged=0x00000001\n")&&strstr(b,"\npair_free_returned=0x00000002\n")&&strstr(b,"\nroundtrip_result=0x00000001\n")&&strstr(b,"\ndescriptor_unchanged=0x00000001\n")&&strstr(b,"\ncallbacks_quiet=0x00000001\n")?1:-1;}
#include "local-launcher.h"
static void alloc_test(SceUID fd,int s,int n,unsigned idx,unsigned wi,uint32_t wifi_flags){SceUID g=sceIoOpen(ALLOC_GATE,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_EXCL,0666);record(fd,"alloc_gate_open",g);if(g<0)return;int wr=sceIoWrite(g,ALLOC_VALUE,sizeof ALLOC_VALUE-1),cl=sceIoClose(g);record(fd,"alloc_gate_write",wr);record(fd,"alloc_gate_close",cl);if(wr!=(int)sizeof ALLOC_VALUE-1||cl<0)return;
 int ready=0;for(unsigned i=0;i<100;i++){ready=alloc_report_ready();if(ready)break;sceKernelDelayThread(100000);}record(fd,"alloc_report_ready",ready);
 int an=fetch(fd,&post,"final_list_rc","final_canary"),bn=fetch(fd,&repeat,"final_repeat_rc","final_repeat_canary");const uint8_t mac[6]={2,0x56,0x54,0x91,1,1};unsigned final=own_index(&base,n,&post,an,&repeat,bn,mac);uint32_t w=0,o=0;int a=query(s,"wlan0",FLAGS,&w),b=query(s,"other0",FLAGS,&o);record(fd,"final_other_index",final);record(fd,"final_other_flags",o);record(fd,"final_wifi_flags",w);int x=locate(&base,n,"wlan0"),y=locate(&post,an,"wlan0"),z=locate(&repeat,bn,"wlan0");int mtu=x>=0&&y>=0&&z>=0&&word(row(&base,x)+0x58)==word(row(&post,y)+0x58)&&word(row(&post,y)+0x58)==word(row(&repeat,z)+0x58)&&word(row(&base,x)+0x5c)==word(row(&post,y)+0x5c)&&word(row(&post,y)+0x5c)==word(row(&repeat,z)+0x5c);record(fd,"final_wifi_mtu_unchanged",mtu);int pass=ready==1&&idx&&final==idx&&a==0&&b==0&&w==wifi_flags&&o==0x8802&&mtu;if(record(fd,"alloc_readback_pass",pass)&&pass)local_test(fd,s,n,idx,wi,wifi_flags);
}
static int fixture(void){
 SceIoStat st;int r=sceIoGetstat(REPORT,&st),g=sceIoGetstat(GATE,&st);
 if((uint32_t)sceIoGetstat(PARK_GATE2,&st)!=0x80010002u||(uint32_t)sceIoGetstat(REARM_GATE2,&st)!=0x80010002u||(uint32_t)sceIoGetstat(RESUME_GATE2,&st)!=0x80010002u)return 1;
 if((uint32_t)sceIoGetstat(PARK_GATE,&st)!=0x80010002u||(uint32_t)sceIoGetstat(REARM_GATE,&st)!=0x80010002u||(uint32_t)sceIoGetstat(RESUME_GATE,&st)!=0x80010002u)return 1;
 if((uint32_t)r!=0x80010002u||(uint32_t)g!=0x80010002u||(uint32_t)sceIoGetstat(ALLOC_GATE,&st)!=0x80010002u||(uint32_t)sceIoGetstat(ALLOC_REPORT,&st)!=0x80010002u||(uint32_t)sceIoGetstat(IO_REPORT,&st)!=0x80010002u||(uint32_t)sceIoGetstat(CONFIG_GATE,&st)!=0x80010002u||(uint32_t)sceIoGetstat(LINK_GATE,&st)!=0x80010002u||(uint32_t)sceIoGetstat(RUN_GATE,&st)!=0x80010002u||(uint32_t)sceIoGetstat(CLEAN_GATE,&st)!=0x80010002u||(uint32_t)sceIoGetstat(STOP_GATE,&st)!=0x80010002u)return 1;
 SceUID fd=sceIoOpen(LOADER,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_EXCL,0666);if(fd<0)return 1;
 int s=-1;unsigned before=0,lo=0,wi=0;uint32_t v=0,wifi_flags=0;int rc;
 if(!record(fd,"attempt",1)||!record(fd,"supervisor_pid",sceKernelGetProcessId())||!record(fd,"shell_epoch_initial",supervisor.shell_epoch))goto done;
 s=sceNetSyscallSocket("vt_netio27",SCE_NET_AF_INET,SCE_NET_SOCK_DGRAM,0);record(fd,"socket_result",s);if(s<0)goto done;
 rc=query(s,"wlan0",FLAGS,&v);record(fd,"before_wifi_rc",rc);record(fd,"before_wifi_flags",v);if(rc<0||!(v&1))goto done;wifi_flags=v;
 before=snapshot(fd,s,"before");if(!record(fd,"before_mask",before)||before!=0)goto done; /* refuse if another other* interface exists */
 int n=fetch(fd,&base,"before_list_rc","before_canary"),n2=fetch(fd,&again,"before_repeat_rc","before_repeat_canary");
 if(n<0||n2<0||!stable_names(&base,n,&again,n2)||locate(&base,n,"wlan0")<0||locate(&base,n,"lo0")<0||locate(&base,n,"other0")>=0){record(fd,"preflight_refused",1);goto done;}
 record(fd,"list_preflight",1);
 int index_pre=route_baseline(fd,0,&lo,&wi)&&known_indices(&base,n,lo,wi)&&known_indices(&again,n2,lo,wi)&&preserved_indices(&base,n,&again,n2);record(fd,"index_preflight",index_pre);if(!index_pre)goto done;
 if(sceIoGetstat(MODULE,&st)<0){record(fd,"module_missing",1);goto done;}
 SceUID mod=taiLoadStartKernelModule(MODULE,0,NULL,0);
 if(!record(fd,"load_result",mod)||mod<0)goto done;
 NativeEventAPI *ap=&nap;int helper_status=-1;
 SceUID hm=sceKernelLoadStartModule("ux0:app/VTBG00003/vt_event_bg91.suprx",sizeof ap,&ap,0,NULL,&helper_status);
 if(!record(fd,"event_helper",hm)||hm<0||helper_status||!nap.event||nap.event()!=0||!nap.pilot)goto done;
 pilot_call=nap.pilot;
 SceUID gate=sceIoOpen(GATE,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_EXCL,0666);
 if(gate>=0){int w=sceIoWrite(gate,GATE_VALUE,sizeof GATE_VALUE-1);int c=sceIoClose(gate);record(fd,"gate_write",w);record(fd,"gate_close",c);}else record(fd,"gate_open_error",gate);
 record(fd,"resident_until_reboot",1);record(fd,"complete",1);
 int ready=0;for(unsigned i=0;i<100;i++){if(report_ready()){ready=1;break;}sceKernelDelayThread(100000);}
 record(fd,"attach_confirmed",ready);if(!ready)goto done;
 unsigned after=snapshot(fd,s,"after_");record(fd,"after_mask",after);
 int unit=unique_new(before,after);record(fd,"new_other_unit",unit);
 if(unit==0){rc=query(s,"other0",FLAGS,&v);record(fd,"new_flags_rc",rc);record(fd,"new_flags",v);if(rc==0&&v==0x8802){int an=fetch(fd,&post,"after_list_rc","after_canary"),bn=fetch(fd,&repeat,"after_repeat_rc","after_repeat_canary");correlate(fd,n,an,bn);unsigned al=0,aw=0;int rt=route_baseline(fd,1,&al,&aw)&&al==lo&&aw==wi&&known_indices(&post,an,al,aw)&&known_indices(&repeat,bn,al,aw);record(fd,"route_indices_unchanged",rt);const uint8_t mac[6]={2,0x56,0x54,0x91,1,1};unsigned idx=own_index(&base,n,&post,an,&repeat,bn,mac);record(fd,"other_index_candidate",idx);int w=locate(&base,n,"wlan0"),x=locate(&post,an,"wlan0"),y=locate(&repeat,bn,"wlan0");int wifi=w>=0&&x>=0&&y>=0&&word(row(&base,w)+0x58)==word(row(&post,x)+0x58)&&word(row(&post,x)+0x58)==word(row(&repeat,y)+0x58)&&word(row(&base,w)+0x5c)==word(row(&post,x)+0x5c)&&word(row(&post,x)+0x5c)==word(row(&repeat,y)+0x5c);rc=query(s,"wlan0",FLAGS,&v);int ok=idx!=0&&rt&&wifi&&rc==0&&v==wifi_flags;record(fd,"index_candidate_pass",ok);if(ok)alloc_test(fd,s,n,idx,wi,wifi_flags);}}
 if(resume_abort||resume_epoch>=0)goto done;
 rc=query(s,"wlan0",FLAGS,&v);record(fd,"after_wifi_rc",rc);record(fd,"after_wifi_flags",v);record(fd,"snapshot_complete",1);
done:if(s>=0&&!resume_abort&&!control_retired)sceNetSyscallClose(s);record(fd,"launcher_done",1);sceIoClose(fd);memset(&base,0,sizeof base);memset(&again,0,sizeof again);memset(&post,0,sizeof post);memset(&repeat,0,sizeof repeat);return resume_abort?1:0;
}

#include "../../service-lifecycle/child-rebind.h"
#define VT_SIMPLE_RETAINED 1
#define VT_LOGIN_COLD_PREPARE 1
#include "../../release-service/cold-start-vita.h"
#include "../../release-service/local-signout-vita.h"
#include "../../release-service/login-controller.h"
extern int vt91_promote_resident(int);

int main(void){
 vlc_log("login_child_main",1);int gate=vtWakeGate(),ticket=-1,rc=1,entered=0;
 for(unsigned i=0;gate<0&&i<100;i++){sceKernelDelayThread(100000);gate=vtWakeGate();}
 vlc_log("login_child_wake",gate);
 if(gate>=0){ticket=vtBackgroundHandoff(3,0);vlc_log("login_child_claim",ticket>0?0:ticket);
  if(ticket>0){supervisor=(BG66){.shell_epoch=gate,.session=1};int io=vt_io_generation(gate);vlc_log("login_child_io",io);
   if(io){int net=_vita_net_init();vlc_log("login_child_net_init",net);
    if(net==0){int login=vlc_run((unsigned)ticket,gate);
     if(login==VL_RUN_PROMOTE){int promoted=vt91_promote_resident(supervisor.shell_epoch);vlc_log("resident91_promote",promoted);
      if(promoted){if(sl_reuse_ready){rc=sl_reuse_run();entered=sl_reuse_claimed;}else{entered=1;rc=fixture();}}else{(void)vlc_terminal(VL_UNCERTAIN);for(;;)sceKernelDelayThread(1000000);}}
     else if(login==VL_RUN_UNCERTAIN){for(;;)sceKernelDelayThread(1000000);}else rc=0;
    }
   }
  }
 }
 if(ticket>0&&!entered)(void)vtBackgroundHandoff(4,(unsigned)ticket);
 (void)sceAppMgrDestroyAppByAppId(-2);return rc;
}
