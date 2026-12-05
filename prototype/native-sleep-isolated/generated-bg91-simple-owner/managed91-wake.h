/* Included on the sole launcher owner thread. All route operations happen
 * after the Rust session has returned and old native forwarding is fenced.
 * Reuse the BG82 link handoff, with a kernel-proved stage rather than a log
 * substring and with no fixed number of sessions. */
static void m90_pending(void){
 if(!m83_initialized)return;
 m83_proof=0;m83_ip=0;
 m83.phase=m83.wanted?UI_RECONNECTING:(m83.started?UI_STOPPING:UI_OFF);
 m83_update(0);
}
static int m90_same_epoch(void){
 return nap.event&&nap.event()==(int)supervisor.native_epoch&&vtWakeGate()==supervisor.shell_epoch&&vtBackgroundShouldStop()!=1;
}
static int m90_underlay_wait(SceUID fd,unsigned idx,unsigned wi){
 int announced=0;unsigned lo=0,w=0;uint32_t flags=0;
 while(m90_same_epoch()){
  if(!m86_heartbeat()){resume_abort=1;return 0;}
  m90_pending();
  if(!query(pilot_fd,"wlan0",FLAGS,&flags)&&(flags&0x41)==0x41&&route_baseline(fd,1,&lo,&w)&&w==wi&&resume_identity(fd,pilot_n,idx))return 1;
  if(!announced){record(fd,"managed_underlay_wait",1);announced=1;}
  sceKernelDelayThread(500000);
 }
 return 0;
}
static int m90_retire_same(void){
 if(m90_action(m90_same_epoch(),0,peer_transport_retired&&p90_retire_pending,pilot_route.state==FR_LIVE,pilot_changed,resume_abort)!=M90_SAME)return 0;
 p81_cleanup=1;p81_wake=(int)supervisor.native_epoch;p81_shell=supervisor.shell_epoch;
 int ok=m89_wait_retire();
 if(ok)ok=!fr_park(&pilot_route,pilot_token)&&pilot_del(pilot_msg.own,UINT32_MAX)&&pilot_add(LOCAL_IP,TEST_MASK,TEST_NET+3);
 p81_cleanup=0;
 if(!ok||!sl_report_route(P96_ROUTE_CLEAR))return 0;
 p90_retire_pending=0;pilot_clean_retired=1;pilot_attempted=pilot_changed=0;
 record(pilot_log,"pilot_routes_restored",1);return 1;
}
static int m90_wake_stage(unsigned wanted){
 P69Message m={.op=P90_WAKE_STATE,.epoch=supervisor.native_epoch,.shell=(unsigned)supervisor.shell_epoch,.session=supervisor.session};
 if(!pilot_call)return 0;
 int rc=pilot_call(&m,sizeof m);
 return !rc&&m.len==wanted;
}
static int m90_wait_stage(unsigned wanted){
 uint64_t start=sceKernelGetSystemTimeWide();
 while(pilot_epoch()&&sceKernelGetSystemTimeWide()-start<15000000ull){
  if(m90_wake_stage(wanted))return 1;
  m90_pending();sceKernelDelayThread(100000);
 }
 return 0;
}
static int m90_wake(SceUID fd,int *control,int original_n,unsigned idx,unsigned wi){
 unsigned mutating=0;
retry_wake:
 mutating=0;
 if(resume_abort||peer_active||supervisor.session==UINT32_MAX)return 0;
 int active=pilot_changed&&pilot_route.state==FR_LIVE;
 if(pilot_changed&&!active)return 0; /* ambiguous mutation: no blind repair */
 int wake=-1,gate=-1,s=-1;char rearm[96],resume[96];
 unsigned retiring=supervisor.session;
 while(vtBackgroundShouldStop()!=1){
  int e=nap.event?nap.event():-1,g=vtWakeGate();
  if(e>=0&&np_real_wake(supervisor.native_epoch,(uint32_t)e)&&m90_shell_bind(supervisor.shell_epoch,g)){
   wake=e;gate=g;break;
  }
  if(e==(int)supervisor.native_epoch&&g==supervisor.shell_epoch)return 1;
  sceKernelDelayThread(100000);
 }
 if(wake<0||!w82_gate(rearm,REARM_GATE,wake)||!w82_gate(resume,RESUME_GATE,wake))goto fail;
 p81_cleanup=1;p81_wake=wake;p81_shell=gate;shell_ready=gate;
 if(!m90_wait_stage(1)||!pilot_epoch())goto fail;
 uint64_t drain_at=sceKernelGetSystemTimeWide();int drained=0;
 while(pilot_epoch()&&sceKernelGetSystemTimeWide()-drain_at<15000000ull){
  if(vt_io_generation(gate)){drained=1;break;}
  m90_pending();sceKernelDelayThread(100000);
 }
 if(!drained||!pilot_epoch())goto fail;
 /* Never allocate new sockets until the old transport registry is retired. */
 peer_transport_retired=1;pilot_armed=0;
 if(m90_action(0,1,peer_transport_retired,active,pilot_changed,resume_abort)!=M90_WAKE)goto fail;
 if(*control>=0){int rc=sceNetSyscallClose(*control);if(rc&&rc!=-9)goto fail;*control=-1;pilot_fd=-1;control_retired=1;}
 s=sceNetSyscallSocket("vt90_wake",2,SCE_NET_SOCK_DGRAM,0);if(s<0)goto fail;
 pilot_fd=s;*control=s;
 uint32_t ip=active?pilot_msg.own:LOCAL_IP,mask=active?UINT32_MAX:TEST_MASK;
 uint32_t wf=0,fl=0;unsigned lo=0,newwi=0;
 while(pilot_epoch()){
  m90_pending();
  if(resume_identity(fd,original_n,idx)&&pilot_alias(ip,mask)&&!query(s,"wlan0",FLAGS,&wf)&&(wf&0x41)==0x41&&route_baseline(fd,1,&lo,&newwi)&&newwi==wi&&!query(s,"other0",FLAGS,&fl)&&(fl&0x8802u)==0x8802u)break;
  sceKernelDelayThread(500000);
 }
 if(!pilot_epoch()||!pilot_alias(ip,mask))goto fail;
 if(!(fl&1u)){IfReq fr={0};memcpy(fr.name,"other0",7);fr.u.flags=(uint16_t)(fl|1u);if(!pilot_epoch()||sceNetSyscallIoctl(s,SET_FLAGS,&fr))goto fail;}
 if(!pilot_epoch()||!marker(fd,rearm,REARM_VALUE))goto fail;
 if(!m90_wait_stage(2)||!pilot_epoch())goto fail;
 while(pilot_epoch()){if(!query(s,"other0",FLAGS,&fl)&&(fl&0x441u)==0x41u)break;m90_pending();sceKernelDelayThread(100000);}
 if(!pilot_epoch()||(fl&0x441u)!=0x41u)goto fail;
 if(active){
  M89Wait wait={0};Detail stable={0};
  for(;;){
   if(!pilot_epoch())goto fail;
   m90_pending();
   Detail sample={0};int ready=m89_retire_sample(&sample,0);
   if(ready&&(!wait.samples||!mr_same(&stable,&sample))){wait=(M89Wait){0};stable=sample;}
   unsigned action=m89_wait(&wait,sceKernelGetSystemTimeWide(),pilot_epoch(),peer_transport_retired,1,ready);
   if(action==M89_BLOCK)goto fail;
   if(action==M89_READY&&m89_retire_sample(&stable,1))break;
   sceKernelDelayThread(500000);
  }
  mutating=1;if(fr_recover_park(&pilot_route,pilot_token)||!pilot_epoch()||!pilot_del(ip,mask)||!pilot_add(LOCAL_IP,TEST_MASK,TEST_NET+3))goto fail;
  if(!sl_report_route(P96_ROUTE_CLEAR))goto fail;
  pilot_changed=0;pilot_attempted=0;mutating=0;
 }
 if(!pilot_epoch()||!pilot_alias(LOCAL_IP,TEST_MASK)||!resume_identity(fd,original_n,idx))goto fail;
 mutating=1;supervisor.parked=1;
 if(!bg66_commit(&supervisor,(uint32_t)wake,gate,vtBackgroundShouldStop()==1,1,1))goto fail;
 resume_epoch=wake;p81_cleanup=0;pilot_attempted=pilot_changed=pilot_pass=0;pilot_clean_retired=p90_retire_pending=0;
 memset(&pilot_route,0,sizeof pilot_route);
 if(!m90_same_epoch()||!marker(fd,resume,RESUME_VALUE))goto fail;
 for(unsigned i=0;i<100&&m90_same_epoch();i++){
  if(m86_heartbeat()){m87_retry_ready();record(fd,"active_fresh_session",supervisor.session);return 1;}
  sceKernelDelayThread(100000);
 }
fail:
 if(wake>=0&&m91_interrupted((uint32_t)wake,nap.event?nap.event():-1,mutating,vtBackgroundShouldStop()==1)==M91_RETRY_WAKE){
  p81_cleanup=0;record(fd,"wake_superseded",wake);goto retry_wake;
 }
 record(fd,"active_recovery_failed",retiring);resume_abort=1;p81_cleanup=0;return 0;
}
