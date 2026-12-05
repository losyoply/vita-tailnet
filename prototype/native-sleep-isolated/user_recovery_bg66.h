/* Reuse exact 65 identity, alias, UP, link and route operations. The
 * supervisor owns three separate socket sessions, not a VPN lease. */
static int resume_epoch=-1;
static int same_wake(int w){return nap.event&&w>=0&&nap.event()==w&&vtBackgroundShouldStop()!=1&&(shell_ready<0||vtWakeGate()==shell_ready);}
static int ready_network(int w){
 shell_ready=-1;
 for(unsigned i=0;i<5900&&same_wake(w);i++){
  int g=vtWakeGate();if(bg66_ready(&supervisor,(uint32_t)w,g,vtBackgroundShouldStop()==1)){shell_ready=g;return same_wake(w);}
  sceKernelDelayThread(100000);
 }
 return 0;
}
static int resume_identity(SceUID fd,int original_n,unsigned idx){
 int a=fetch(fd,&post,"wake_list","wake_canary"),b=fetch(fd,&repeat,"wake_repeat","wake_repeat_canary");
 int i=locate(&post,a,"other0"),j=locate(&repeat,b,"other0");
 if(i>=0&&j>=0){record(fd,"wake_mac_a",wake_mac_mask(row(&post,i),local_mac));record(fd,"wake_mac_b",wake_mac_mask(row(&repeat,j),local_mac));}
 return wake_final_index(&base,original_n,&post,a,&repeat,b,local_mac)==idx;
}
static int native_resume(SceUID fd,int *udp,int *control,int original_n,unsigned idx,unsigned wi,unsigned before){
 int second=before==12,w=-1;shell_ready=-1;
 if(before!=6&&before!=12)return 0;
 for(unsigned i=0;i<6000&&vtBackgroundShouldStop()!=1;i++){
  int e=nap.event?nap.event():-1;if(e>=0&&np_real_wake(supervisor.native_epoch,(uint32_t)e)){w=e;break;}
  sceKernelDelayThread(100000);
 }
 if(w<0||!record(fd,second?"real_wake2":"real_wake",(uint32_t)w)||!wait_io(second?"\nretained_descriptor2=0x00000001\n":"\nretained_descriptor=0x00000001\n",100,0))return 0;
 if(!ready_network(w)||!record(fd,"shell_ready",shell_ready)||!same_wake(w))return 0;
 int s=sceNetSyscallSocket("vt66_control",2,SCE_NET_SOCK_DGRAM,0);if(s<0)return 0;
 TestAddrReq req;uint32_t fl=0,wf=0;unsigned lo=0,newwi=0;
 NativeSleepProbe p={.base_event=supervisor.native_epoch,.event=(uint32_t)w,.verified_event=(uint32_t)w,.before_rounds=6,.ready=1};
 p.identity=resume_identity(fd,original_n,idx);p.alias=address(s,&req)==0&&own_address(&req);p.flags_known=query(s,"other0",FLAGS,&fl)==0;p.flags=fl;
 if(!record(fd,"wake_flags_before",fl)||!record(fd,"wake_identity",p.identity)||!record(fd,"wake_alias",p.alias)||!same_wake(w)||query(s,"wlan0",FLAGS,&wf)||((wf&0x41)!=0x41)||!route_baseline(fd,1,&lo,&newwi)||newwi!=wi)goto fail;
 unsigned action=np_decide(&p);if(action==NP_RAISE_UP){
  IfReq fr={0};memcpy(fr.name,"other0",7);fr.u.flags=(uint16_t)(fl|1u);
  if(!same_wake(w))goto fail;
  int r=sceNetSyscallIoctl(s,SET_FLAGS,&fr);if(!record(fd,"wake_admin_up_rc",r)||r)goto fail;
  p.up_attempted=1;
  for(unsigned i=0;i<30&&same_wake(w);i++){if(!query(s,"other0",FLAGS,&fl)&&(fl&1u))break;sceKernelDelayThread(100000);}
  p.flags=fl;action=np_decide(&p);
 }
 if(action!=NP_LINK_UP||!same_wake(w)||!marker(fd,second?REARM_GATE2:REARM_GATE,REARM_VALUE)||!wait_io(second?"\nwake_link_ready2=0x00000001\n":"\nwake_link_ready=0x00000001\n",100,0))goto fail;
 p.link_attempted=1;
 for(unsigned i=0;i<30&&same_wake(w);i++){if(!query(s,"other0",FLAGS,&fl)&&(fl&0x441u)==0x41u)break;sceKernelDelayThread(100000);}
 p.flags=fl;if(!record(fd,"wake_flags_after",fl)||!same_wake(w))goto fail;
 p.identity=resume_identity(fd,original_n,idx);p.alias=address(s,&req)==0&&own_address(&req);
 p.route_exact=target_route(fd,PEER_IP,idx,"other0",1);if(!same_wake(w)||!p.route_exact)goto fail;
 *udp=sceNetSyscallSocket("vt66_udp",2,SCE_NET_SOCK_DGRAM,0);if(*udp<0)goto fail;
 TestSin local;set_sin(&local,LOCAL_IP,LOCAL_PORT);p.socket_fresh=sceNetSyscallBind(*udp,&local,sizeof local)==0;
 int proof=np_decide(&p)==NP_RUN_ROUNDS;
 if(!same_wake(w)||!bg66_commit(&supervisor,(uint32_t)w,shell_ready,vtBackgroundShouldStop()==1,proof,p.socket_fresh))goto fail;
 if(!same_wake(w)||!marker(fd,second?RESUME_GATE2:RESUME_GATE,RESUME_VALUE)||!record(fd,"fresh_session",supervisor.session)||!record(fd,"supervisor_pid",sceKernelGetProcessId()))goto fail;
 *control=s;resume_epoch=w;return 1;
fail:
 if(same_wake(w)){if(*udp>=0){sceNetSyscallClose(*udp);*udp=-1;}sceNetSyscallClose(s);}
 record(fd,"wake_recovery_failed",1);return 0;
}
