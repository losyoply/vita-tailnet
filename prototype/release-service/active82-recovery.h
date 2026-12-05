/* Included after BG81 multi-user adapter. Retire old raw sockets before
 * new allocations. No cleanup while asleep; no optimistic route deletes.
 * Keep the original underlay snapshot: changed DHCP is an explicit blocker
 * for this first active-wake candidate, not an excuse to rebase blindly. */
#include "recover-route.h"
#include "retirement.h"
static Retirement p81_retirement;
static int active82_recover(SceUID fd,int *control,int original_n,unsigned idx,unsigned wi){
 if(!p81_deferred||!p81_announced||!pilot_attempted||!pilot_armed||pilot_route.state!=FR_LIVE||supervisor.session>=W82_TEST_SESSIONS||peer_active)return 0;
 int wake=-1,gate=-1,s=-1;unsigned native_retired=0;char rearm[96],resume[96];unsigned retiring=supervisor.session;
 RSTicket old={pilot_token.serial,{pilot_token.native,pilot_token.shell,retiring,1}};
 if(!rt_begin(&p81_retirement,old))return 0;
 for(unsigned i=0;i<6000&&vtBackgroundShouldStop()!=1;i++){int e=nap.event?nap.event():-1;int g=vtWakeGate();if(e>=0&&np_real_wake(old.network.native,(uint32_t)e)&&g>old.network.shell&&(g&3)==2){wake=e;gate=g;break;}sceKernelDelayThread(100000);}
 if(wake<0||!w82_gate(rearm,REARM_GATE,wake)||!w82_gate(resume,RESUME_GATE,wake)||!wait_session_io("retained_descriptor",retiring,100))goto fail;
 p81_cleanup=1;p81_wake=wake;p81_shell=gate;shell_ready=gate;
 for(unsigned i=0;i<100&&pilot_epoch();i++){int rc=m78_cmd(P81_RETIRED,0);if(!rc&&pilot_msg.len==1){native_retired=1;break;}sceKernelDelayThread(10000);}
 if(!native_retired||!pilot_epoch()||!vt_io_generation(gate))goto fail;
 /* Old session function has returned; generation publication proves old
  * network-using worker threads are gone. No new raw socket yet. */
 for(unsigned i=0;i<multi_plan.plan.network.count;i++){int sock=multi_fixture[i].fd;if(sock>=0){if(!pilot_epoch())goto fail;int rc=sceNetSyscallClose(sock);if(rc&&rc!=-9)goto fail;multi_fixture[i].fd=-1;}}
 if(*control>=0){if(!pilot_epoch())goto fail;int rc=sceNetSyscallClose(*control);if(rc&&rc!=-9)goto fail;*control=-1;pilot_fd=-1;control_retired=1;}
 if(!pilot_epoch())goto fail;
 s=sceNetSyscallSocket("vt82_recover",2,SCE_NET_SOCK_DGRAM,0);if(s<0)goto fail;pilot_fd=s;
 uint32_t wf=0,fl=0;unsigned lo=0,newwi=0;
 if(!resume_identity(fd,original_n,idx)||!pilot_alias(pilot_msg.own,UINT32_MAX)||!pilot_epoch()||query(s,"wlan0",FLAGS,&wf)||(wf&0x41)!=0x41||!route_baseline(fd,1,&lo,&newwi)||newwi!=wi||query(s,"other0",FLAGS,&fl)||(fl&0x8802u)!=0x8802u)goto fail;
 if(!(fl&1u)){IfReq fr={0};memcpy(fr.name,"other0",7);fr.u.flags=(uint16_t)(fl|1u);if(!pilot_epoch()||sceNetSyscallIoctl(s,SET_FLAGS,&fr))goto fail;}
 if(!pilot_epoch()||!marker(fd,rearm,REARM_VALUE)||!wait_session_io("wake_link_ready",retiring,100))goto fail;
 for(unsigned i=0;i<30&&pilot_epoch();i++){if(!query(s,"other0",FLAGS,&fl)&&(fl&0x441u)==0x41u)break;sceKernelDelayThread(100000);}
 if(!pilot_epoch()||(fl&0x441u)!=0x41u)goto fail;
 pilot_armed=0; /* positive kernel retirement, not merely a timeout */
 RTProof proof={.now={(uint32_t)wake,gate,retiring+1,1},.native_revoked=1,.workers_gone=1,.transport_gone=1,.descriptor_exact=1,.alias_known=1};
 /* Read-only preflight while old route guard still refers to old plan. */
 for(unsigned i=0;i<pilot_route.plan.count;i++)if(!pilot_epoch()||vt_host_route_retire_preflight(&pilot_route.routes[i]))goto fail;
 proof.routes_known=1;if(rt_poll(&p81_retirement,proof)!=RT_BEGIN_CLEAN||!rt_mutate(&p81_retirement,proof)||!pilot_epoch())goto fail;
 if(fr_recover_park(&pilot_route,pilot_token)||!pilot_epoch()||!pilot_del(pilot_msg.own,UINT32_MAX)||!pilot_add(LOCAL_IP,TEST_MASK,TEST_NET+3)||!pilot_epoch())goto fail;
 if(!rt_complete(&p81_retirement,proof,1,1))goto fail;
 record(fd,"active_routes_retired",1);supervisor.parked=1;
 if(!bg66_commit(&supervisor,(uint32_t)wake,gate,vtBackgroundShouldStop()==1,1,1))goto fail;
 peer_passes=pilot_passes=retiring;pilot_attempted=pilot_changed=pilot_pass=p81_deferred=p81_cleanup=p81_announced=0;resume_epoch=wake;*control=s;
 if(!same_wake(wake)||!marker(fd,resume,RESUME_VALUE)||!record(fd,"active_fresh_session",supervisor.session)||!record(fd,"supervisor_pid",sceKernelGetProcessId()))goto fail;
 return 1;
fail:record(fd,"active_recovery_failed",1);resume_abort=1;p81_cleanup=0;return 0;
}
