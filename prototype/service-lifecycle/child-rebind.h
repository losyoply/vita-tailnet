#ifndef VT_CHILD_REBIND_H
#define VT_CHILD_REBIND_H
/* Included in new daemon only. Retain the exact old physical driver and
 * enter the existing service loop without repeating the cold fixture. */
static P69Message sl_reuse_identity;
static int sl_reuse_ready,sl_reuse_claimed;
static int sl_reuse_call(unsigned op,int gate,P69Message *m){
 if(!nap.event||!pilot_call||vtWakeGate()!=gate||vtBackgroundShouldStop()!=0)return 0;
 int epoch=nap.event();if(epoch<0)return 0;
 for(unsigned i=0;i<30;i++){
  memset(m,0,sizeof *m);m->op=op;m->epoch=(unsigned)epoch;m->shell=(unsigned)gate;
  int rc=pilot_call(m,sizeof *m);if(!rc){if(op==P97_CLAIM_RETAINED)sl_reuse_claimed=1;return m->op==op&&m->session&&m->peer&&m->epoch==(unsigned)epoch&&m->shell==(unsigned)gate;}
  if(rc!=EAGAIN)return 0;
  sceKernelDelayThread(3000);
 }return 0;
}
static int sl_reuse_prepare(int gate){
 if(!nap.event){NativeEventAPI *ap=&nap;int status=-1;SceUID hm=sceKernelLoadStartModule("ux0:app/VTBG00003/vt_event_bg91.suprx",sizeof ap,&ap,0,NULL,&status);if(hm<0||status||!nap.event||!nap.pilot)return 0;pilot_call=nap.pilot;}
 sl_reuse_ready=sl_reuse_call(P97_QUERY_RETAINED,gate,&sl_reuse_identity);return sl_reuse_ready;
}
static int sl_reuse_run(void){
 int gate=vtWakeGate();P69Message proof={0};int rc=1,s=-1;
 SceUID fd=sceIoOpen(LOADER,SCE_O_WRONLY|SCE_O_APPEND,0666);if(fd<0)return 1;
 if(!sl_reuse_ready||gate<0||!sl_reuse_call(P97_QUERY_RETAINED,gate,&proof)||proof.session!=sl_reuse_identity.session||proof.peer!=sl_reuse_identity.peer||proof.epoch!=sl_reuse_identity.epoch||proof.shell!=sl_reuse_identity.shell)goto done;
 unsigned idx=proof.peer&65535u,wi=proof.peer>>16,lo=0,w=0;uint32_t flags=0,other=0;
 s=sceNetSyscallSocket("vt_rebind",2,SCE_NET_SOCK_DGRAM,0);if(s<0)goto done;
 int a=fetch(fd,&post,"rebind_list_rc","rebind_canary"),b=fetch(fd,&repeat,"rebind_repeat_rc","rebind_repeat_canary");
 if(a<2||!stable_names(&post,a,&repeat,b)||!preserved_indices(&post,a,&repeat,b)||locate(&post,a,"other0")<0)goto done;
 int n=0;prepare(&base);for(int j=0;j<a;j++)if(strncmp((const char*)row(&post,j),"other0",16))memcpy(base.data+(n++)*STRIDE,row(&post,j),STRIDE);
 if(wake_final_index(&base,n,&post,a,&repeat,b,local_mac)!=idx||!route_baseline(fd,1,&lo,&w)||w!=wi||!known_indices(&base,n,lo,wi)||query(s,"wlan0",FLAGS,&flags)||(flags&0x41)!=0x41||query(s,"other0",FLAGS,&other)||(other&0x441)!=0x41)goto done;
 pilot_log=fd;pilot_fd=s;pilot_n=n;pilot_idx=idx;pilot_wifi=wi;
 if(!pilot_alias(LOCAL_IP,TEST_MASK)||!target_route(fd,PEER_IP,idx,"other0",1)||!sl_reuse_call(P97_CLAIM_RETAINED,gate,&proof)||proof.session!=sl_reuse_identity.session||proof.peer!=sl_reuse_identity.peer)goto done;
 supervisor=(BG66){.native_epoch=proof.epoch,.shell_epoch=gate,.session=proof.session};
 record(fd,"retained_rebind_pid",sceKernelGetProcessId());record(fd,"retained_rebind_session",supervisor.session);
 sl_managed_loop(fd,&s,n,idx,wi);
 /* Same terminal behavior as the original managed loop. Never unload
  * the driver or clear ownership from an uncertain child exit. */
 if(m83_initialized){m83_proof=0;m83_ip=0;m83.phase=UI_ERROR;m83_update(1);}resume_abort=1;
done:if(s>=0&&!resume_abort&&!control_retired)sceNetSyscallClose(s);sceIoClose(fd);return rc;
}
#endif
