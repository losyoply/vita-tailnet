/* Included after the proven local fixture's route, identity and UDP helpers. */
static int resume_epoch=-1;
static int same_wake(int w){return nap.event&&w>=0&&nap.event()==w;}
static int ready_network(int w){
#ifdef NP_HOST_READY
 /* Experimental host-assisted readiness only. A LAN probe is never a
  * substitute for the following local identity/flags/route checks. The
  * marker is fresh for this single run and exact committed wake word. */
#ifdef NP_IDENTITY65
#define NP_READY_VALUE "VT65-WAKE-%08X\n"
#define NP_READY_PATH "ux0:data/vita-tailnet-host-ready-65.txt"
#else
#define NP_READY_VALUE "VT64-WAKE-%08X\n"
#define NP_READY_PATH "ux0:data/vita-tailnet-host-ready-64.txt"
#endif
 char expected[32],got[32];int n=snprintf(expected,sizeof expected,NP_READY_VALUE,(unsigned)w);
 if(n<=0||n>=(int)sizeof expected)return 0;
 for(unsigned i=0;i<5900&&same_wake(w);i++){
  SceUID f=sceIoOpen(NP_READY_PATH,SCE_O_RDONLY,0);
  if(f>=0){int r=sceIoRead(f,got,sizeof got);sceIoClose(f);if(r==n&&!memcmp(got,expected,n))return same_wake(w);}
  sceKernelDelayThread(100000);
 }
 return 0;
#else
 SceNetCtlInfo a={0},g={0},previous_a={0},previous_g={0};unsigned streak=0;
 int rc=sceNetCtlInit();if(rc<0&&(unsigned)rc!=0x80412102u)return 0;
 for(unsigned i=0;i<60&&same_wake(w);i++){
  int state=0;memset(&a,0,sizeof a);memset(&g,0,sizeof g);
  if(sceNetCtlInetGetState(&state)>=0&&state==3&&sceNetCtlInetGetInfo(SCE_NETCTL_INFO_GET_IP_ADDRESS,&a)>=0&&sceNetCtlInetGetInfo(SCE_NETCTL_INFO_GET_DEFAULT_ROUTE,&g)>=0&&a.ip_address[0]&&g.ip_address[0]&&strcmp(a.ip_address,"0.0.0.0")&&strcmp(g.ip_address,"0.0.0.0")){
   streak=streak&&memcmp(&a,&previous_a,sizeof a)==0&&memcmp(&g,&previous_g,sizeof g)==0?streak+1:1;
   previous_a=a;previous_g=g;if(streak>=3)return same_wake(w);
  }else streak=0;
  sceKernelDelayThread(1000000);
 }
 return 0;
#endif
}
static int resume_identity(SceUID fd,int original_n,unsigned idx){
 int a=fetch(fd,&post,"wake_list","wake_canary"),b=fetch(fd,&repeat,"wake_repeat","wake_repeat_canary");
#ifdef NP_IDENTITY65
 int i=locate(&post,a,"other0"),j=locate(&repeat,b,"other0");
 if(i>=0&&j>=0){const uint8_t *p=row(&post,i),*q=row(&repeat,j);
  record(fd,"wake_mac_a",wake_mac_mask(p,local_mac));record(fd,"wake_mac_b",wake_mac_mask(q,local_mac));
  record(fd,"wake_index_a",list_index(p));record(fd,"wake_index_b",list_index(q));
  record(fd,"wake_mtu_a_058",word(p+0x58));record(fd,"wake_mtu_a_05c",word(p+0x5c));record(fd,"wake_mtu_b_058",word(q+0x58));record(fd,"wake_mtu_b_05c",word(q+0x5c));}
 return wake_final_index(&base,original_n,&post,a,&repeat,b,local_mac)==idx;
#else
 return final_index(&base,original_n,&post,a,&repeat,b,local_mac)==idx;
#endif
}
static int native_resume(SceUID fd,int *udp,int *control,int original_n,unsigned idx,unsigned wi,unsigned before){
 int w=-1;for(unsigned i=0;i<6000;i++){
  int e=nap.event?nap.event():-1;if(e>=0&&np_real_wake(0,(uint32_t)e)){w=e;break;}
  sceKernelDelayThread(100000);
 }
 if(w<0||!record(fd,"real_wake",(uint32_t)w)||!wait_io("\nretained_descriptor=0x00000001\n",100,0))return 0;
 sceKernelDelayThread(2000000);if(!same_wake(w)||!ready_network(w))return 0;
 if(!record(fd,"network_ready",1)||!same_wake(w))return 0;
 int s=sceNetSyscallSocket("vt63_resume_control",2,SCE_NET_SOCK_DGRAM,0);if(s<0)return 0;
 TestAddrReq req;uint32_t fl=0,wf=0;unsigned lo=0,newwi=0;
 NativeSleepProbe p={.event=(uint32_t)w,.verified_event=(uint32_t)w,.before_rounds=before,.ready=1};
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
 if(action!=NP_LINK_UP||!same_wake(w)||!marker(fd,REARM_GATE,REARM_VALUE)||!wait_io("\nwake_link_ready=0x00000001\n",100,0))goto fail;
 p.link_attempted=1;
 for(unsigned i=0;i<30&&same_wake(w);i++){if(!query(s,"other0",FLAGS,&fl)&&(fl&0x441u)==0x41u)break;sceKernelDelayThread(100000);}
 p.flags=fl;if(!record(fd,"wake_flags_after",fl)||!same_wake(w))goto fail;
 p.identity=resume_identity(fd,original_n,idx);p.alias=address(s,&req)==0&&own_address(&req);
 p.route_exact=target_route(fd,PEER_IP,idx,"other0",1);if(!same_wake(w)||!p.route_exact)goto fail;
 *udp=sceNetSyscallSocket("vt63_resume_udp",2,SCE_NET_SOCK_DGRAM,0);if(*udp<0)goto fail;
 TestSin local;set_sin(&local,LOCAL_IP,LOCAL_PORT);p.socket_fresh=sceNetSyscallBind(*udp,&local,sizeof local)==0;
 if(np_decide(&p)!=NP_RUN_ROUNDS||!same_wake(w))goto fail;
 if(!same_wake(w)||!marker(fd,RESUME_GATE,RESUME_VALUE)||!record(fd,"wake_io_admitted",1))goto fail;
 *control=s;resume_epoch=w;return 1;
fail:
 if(same_wake(w))sceNetSyscallClose(s);
 record(fd,"wake_recovery_failed",1);return 0;
}
