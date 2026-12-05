/* Included in launcher.c after read-only route helpers. */
#include "local-route.h"
#include "route-detail.h"
#include "multi-wire.h"
#include "final-identity.h"
#define GET_ADDR 0xc0206921u
#define ADD_ADDR 0x8040691au
#define DEL_ADDR 0x80206919u
#define SET_FLAGS 0x80206910u
typedef struct {uint8_t len,family;uint16_t port;uint32_t addr;uint16_t vport;uint8_t zero[6];} TestSin;
typedef struct {char name[16];TestSin addr,brd,mask;} TestAlias;
typedef struct {char name[16];TestSin addr;} TestAddrReq;
typedef char sin_size[(sizeof(TestSin)==16&&sizeof(TestAlias)==64&&sizeof(TestAddrReq)==32)?1:-1];
static void set_sin(TestSin *s,uint32_t ip,unsigned port){memset(s,0,sizeof *s);s->len=16;s->family=2;s->addr=__builtin_bswap32(ip);s->port=__builtin_bswap16((uint16_t)port);}
static int address(int s,TestAddrReq *r){memset(r,0,sizeof *r);memcpy(r->name,"other0",7);return sceNetSyscallIoctl(s,GET_ADDR,r);}
static int no_address(int rc){return rc==-49||rc==-6;}
static int own_address(const TestAddrReq *r){return r->addr.len==16&&r->addr.family==2&&r->addr.addr==__builtin_bswap32(LOCAL_IP);}
static int marker(SceUID fd,const char *path,const char *v){SceUID g=sceIoOpen(path,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_EXCL,0666);if(g<0)return 0;int n=sceIoWrite(g,v,strlen(v)),r=sceIoClose(g);int ok=n==(int)strlen(v)&&r==0;return record(fd,"io_marker",ok)&&ok;}
static char io_log[1048576];
static int io_has(const char *want){SceUID f=sceIoOpen(IO_REPORT,SCE_O_RDONLY,0);if(f<0)return 0;int n=sceIoRead(f,io_log,sizeof io_log-1);sceIoClose(f);if(n<=0)return 0;io_log[n]=0;return strstr(io_log,want)?1:strstr(io_log,"\nio_result_ready=0x00000001\n")?-1:0;}
static int wait_io(const char *want,unsigned ticks,int terminal){for(unsigned i=0;i<ticks;i++){int r=io_has(want);if(r==1)return 1;if(r<0&&!terminal)return 0;sceKernelDelayThread(100000);}return 0;}
static int read_detail(SceUID fd,int s,uint32_t ip,int masked,const char *name,Detail *out){
 static uint32_t seq=0x56542780;
 uint8_t msg[RH+32] __attribute__((aligned(4))),reply[RCAP] __attribute__((aligned(4)));uint32_t id=++seq;unsigned n=request(msg,!masked,id);w32(msg+RH+4,ip);
 if(masked)w32(msg+RH+20,TEST_MASK);
 SceNetIovec iov={msg,n};SceNetMsghdr mh={0};mh.msg_iov=&iov;mh.msg_iovlen=1;int rc=sceNetSyscallSendmsg(s,&mh,SCE_NET_MSG_DONTWAIT),status=0,rr=-1;uint32_t err=0;
 int logged=record(fd,"scope_query_key",detail_key(ip))&&record(fd,"scope_query_masked",masked)&&record(fd,"scope_send_rc",rc);
 if(logged&&rc==(int)n)for(unsigned i=0;i<40;i++){memset(reply,0,sizeof reply);memset(&mh,0,sizeof mh);iov.iov_base=reply;iov.iov_len=sizeof reply;mh.msg_iov=&iov;mh.msg_iovlen=1;rr=sceNetSyscallRecvmsg(s,&mh,SCE_NET_MSG_DONTWAIT);if(rr==-35||rr==0){sceKernelDelayThread(1000);continue;}if(rr<0||rr>(int)sizeof reply)break;status=detail_parse(reply,rr,id,name,out);if(status==0)continue;err=le32(reply+24);break;}
 /* Only flags, indices, mask, address-family and equality categories; no real addresses. */
 logged=record(fd,"scope_recv_rc",rr)&&record(fd,"scope_parse",status)&&record(fd,"scope_errno",err)&&record(fd,"scope_flags",out->flags)&&record(fd,"scope_bits",out->bits)&&record(fd,"scope_have",out->have)&&record(fd,"scope_index",out->index)&&record(fd,"scope_link_index",out->link_index)&&record(fd,"scope_name_match",out->name_match)&&record(fd,"scope_dst_key",detail_key(out->dst))&&record(fd,"scope_mask",out->mask)&&record(fd,"scope_mask_family",out->mask_family)&&record(fd,"scope_ifa_key",detail_key(out->ifa))&&record(fd,"scope_gw_key",detail_key(out->gw))&&record(fd,"scope_gw_family",out->gw_family)&&record(fd,"scope_gw_link",out->gw_link)&&logged;
 return logged&&status==1;
}
static int target_route(SceUID fd,uint32_t ip,unsigned index,const char *name,int connected){
 int s=sceNetSyscallSocket("vt63_scope",17,SCE_NET_SOCK_RAW,0);if(s<0)return 0;
 Detail peer={0},net={0};int ok=0;
 if(connected){
  /* Separate exact network lookup and normal host lookup; never infer a route
     from a connected address or relax the interface identity check. */
  int a=read_detail(fd,s,TEST_NET,1,name,&net),b=read_detail(fd,s,ip,0,name,&peer);
  int ne=a&&network_exact(&net,index),pe=b&&peer_exact(&peer,index);
  ok=a&&b&&connected_pair(&net,&peer,index);
  ok=record(fd,"scope_network_exact",ne)&&record(fd,"scope_peer_exact",pe)&&record(fd,"scope_pid_match",a&&b&&net.pid==peer.pid)&&ok;
 }else{
  int a=read_detail(fd,s,ip,0,name,&peer);
  ok=a&&interface_exact(&peer,index)&&route_live(&peer)&&(peer.flags&RF_GATEWAY)&&(peer.have&(RD_DST|RD_MASK))==(RD_DST|RD_MASK)&&peer.dst==0&&peer.mask==0;
 }
 sceNetSyscallClose(s);return record(fd,"scope_connected",connected)&&record(fd,"scope_route_match",ok)&&ok;
}
static int receive_body(int s,unsigned seq){unsigned n=round_size(seq);if(!n)return 0;n-=42;
 for(unsigned i=0;i<100;i++){uint8_t b[BODY_MAX+1]={0};TestSin src={0};SceNetIovec iov={b,sizeof b};SceNetMsghdr mh={0};mh.msg_name=&src;mh.msg_namelen=sizeof src;mh.msg_iov=&iov;mh.msg_iovlen=1;int r=sceNetSyscallRecvmsg(s,&mh,SCE_NET_MSG_DONTWAIT);if(r==-35||r==0){sceKernelDelayThread(50000);continue;}if(r<0)return 0;return r==(int)n&&mh.msg_namelen==sizeof src&&src.family==2&&src.addr==__builtin_bswap32(PEER_IP)&&src.port==__builtin_bswap16(PEER_PORT)&&round_body_ok(b,n,0,seq);}return 0;}
static int send_body(int s,unsigned seq){unsigned n=round_size(seq);if(!n)return -1;n-=42;uint8_t b[BODY_MAX];round_body(b,n,1,seq);TestSin peer;set_sin(&peer,PEER_IP,PEER_PORT);SceNetIovec iov={b,n};SceNetMsghdr mh={0};mh.msg_name=&peer;mh.msg_namelen=sizeof peer;mh.msg_iov=&iov;mh.msg_iovlen=1;return sceNetSyscallSendmsg(s,&mh,SCE_NET_MSG_DONTWAIT);}
#include "wake_identity.h"
#include "../user_recovery_bg66.h"
#include "pilot70-user.h"
#include "../../service-lifecycle/reconnect-drain.h"
static void sl_managed_loop(SceUID fd,int *s,int original_n,unsigned idx,unsigned wifi_index){
  m90_main_tid=sceKernelGetThreadId();
  while(vtBackgroundShouldStop()!=1){
   if(!nap.event||nap.event()!=(int)supervisor.native_epoch||vtWakeGate()!=supervisor.shell_epoch){
    if(m90_wake(fd,s,original_n,idx,wifi_index))continue;
    break;
   }
   if(!m86_heartbeat())break;
   if(!m90_underlay_wait(fd,idx,wifi_index)){if(!resume_abort)continue;break;}
   if(!pilot_changed&&!pilot_attempted&&!pilot_armed&&!sl_mark_parked()){record(fd,"park_record_failed",supervisor.session);break;}
   (void)fresh_peer_round(fd,supervisor.session);
   sl_wait_transport(fd);
   if(!nap.event||nap.event()!=(int)supervisor.native_epoch||vtWakeGate()!=supervisor.shell_epoch)continue;
   if(p90_retire_pending&&peer_transport_retired&&!m90_retire_same()){
    if(!nap.event||nap.event()!=(int)supervisor.native_epoch||vtWakeGate()!=supervisor.shell_epoch)continue;
    resume_abort=1;
   }
   if(peer_transport_retired&&pilot_clean_retired&&!resume_abort&&m86_rearm()){
    m87_retry_ready();record(fd,"managed_restart_intent",m83.wanted);for(unsigned i=0;i<20;i++){sceKernelDelayThread(100000);m83_update(0);}continue;
   }
   if(!pilot_clean_retired&&!pilot_attempted&&!pilot_armed&&!pilot_changed&&!resume_abort&&peer_transport_retired&&m86_heartbeat()){
    m87_retry_ready();for(unsigned i=0;i<20;i++){sceKernelDelayThread(100000);m83_update(0);}continue;
   }
   break;
  }
}
static void local_test(SceUID fd,int s,int original_n,unsigned idx,unsigned wifi_index,uint32_t wifi_flags){
 int parked=0,resumed_s=-1;int udp=-1,configured=0,config_started=0,rx_ok=0,tx_ok=0,removed=0,cleanup_ok=0,worker_ok=0,quiesced=1;TestAddrReq req;uint32_t fl=0;
 /* Entire /30 must currently resolve through the same default route. Never replace an existing route. */
 for(unsigned i=0;i<4;i++)if(!target_route(fd,TEST_NET+i,wifi_index,"wlan0",0))goto done;
 int ar=address(s,&req);if(!record(fd,"before_test_address_rc",ar)||!no_address(ar))goto done;
 if(!marker(fd,CONFIG_GATE,CONFIG_VALUE))goto done;
 config_started=1;if(!wait_io("\nconfig_ready=0x00000001\n",50,0))goto done;
 TestAlias alias={0};memcpy(alias.name,"other0",7);set_sin(&alias.addr,LOCAL_IP,0);set_sin(&alias.brd,TEST_NET+3,0);set_sin(&alias.mask,TEST_MASK,0);
 configured=1;int add=sceNetSyscallIoctl(s,ADD_ADDR,&alias);record(fd,"test_address_add_rc",add);
 ar=address(s,&req);if(!record(fd,"test_address_readback",ar==0&&own_address(&req))||add!=0||ar!=0||!own_address(&req))goto done;
 if(query(s,"other0",FLAGS,&fl)!=0)goto done;
 IfReq fr={0};memcpy(fr.name,"other0",7);fr.u.flags=(uint16_t)(fl|1);int up=sceNetSyscallIoctl(s,SET_FLAGS,&fr);if(!record(fd,"test_up_rc",up)||up!=0)goto done;
 udp=sceNetSyscallSocket("vt63_local_udp",2,SCE_NET_SOCK_DGRAM,0);if(!record(fd,"udp_socket_rc",udp)||udp<0)goto done;
 TestSin local;set_sin(&local,LOCAL_IP,LOCAL_PORT);int br=sceNetSyscallBind(udp,&local,sizeof local);if(!record(fd,"udp_bind_rc",br)||br!=0)goto done;
 if(!marker(fd,LINK_GATE,LINK_VALUE)||!wait_io("\nlink_ready=0x00000001\n",50,0))goto done;
 int link=0;for(unsigned i=0;i<30;i++){if(query(s,"other0",FLAGS,&fl)==0&&(fl&0x41)==0x41){link=1;break;}sceKernelDelayThread(100000);}
 if(!record(fd,"link_flags_pass",link)||!link||!target_route(fd,PEER_IP,idx,"other0",1))goto done;
 if(!marker(fd,RUN_GATE,RUN_VALUE))goto done;
 unsigned received=0,sent_count=0;
 for(unsigned seq=0;seq<ROUND_COUNT;seq++){
  if(seq==6||seq==12){
   int second=seq==12;
   char ready[64];snprintf(ready,sizeof ready,"\npilot_worker_ready=0x%08X\n",seq/6);
   if(!wait_io(ready,100,0))break;
   if(sceNetSyscallClose(udp)<0){udp=-1;break;}udp=-1;
   pilot_log=fd;pilot_fd=s;pilot_n=original_n;pilot_idx=idx;pilot_wifi=wifi_index;pilot_pass=0;
   if(!fresh_peer_round(fd,received/6)||!pilot_pass||pilot_passes!=seq/6)break;
   if(!wait_io(second?"\nbefore_twelve_parked=0x00000001\n":"\nbefore_six_parked=0x00000001\n",100,0))break;
   parked=1;control_retired=1;
   if(sceNetSyscallClose(s)<0)break;
   s=-1;
   if(!bg66_park(&supervisor,received,1)||!marker(fd,second?PARK_GATE2:PARK_GATE,PARK_VALUE)||!record(fd,second?"ready_for_real_sleep2":"ready_for_real_sleep",1)||!native_resume(fd,&udp,&resumed_s,original_n,idx,wifi_index,received))break;
   s=resumed_s;
  }
  if(!nap.event||!bg66_io(&supervisor,(uint32_t)nap.event(),vtWakeGate(),seq/6+1,vtBackgroundShouldStop()==1))break;
  unsigned len=round_size(seq);if(!record(fd,"round",seq+1)||!record(fd,"round_frame_bytes",len))break;
  char admitted[64];snprintf(admitted,sizeof admitted,"\nudp_in_published=0x%08X\n",seq+1);
  int published=wait_io(admitted,300,0);record(fd,"round_publish_seen",published?seq+1:0);
  if(!published){record(fd,"round_wait_publish_failed",seq+1);break;}
  if(!bg66_io(&supervisor,(uint32_t)nap.event(),vtWakeGate(),seq/6+1,vtBackgroundShouldStop()==1))break;
  int exact=receive_body(udp,seq);record(fd,"udp_rx_exact",exact);if(!exact)break;received++;
  if(!target_route(fd,PEER_IP,idx,"other0",1))break;
  int sent=send_body(udp,seq);if(!record(fd,"udp_send_rc",sent)||sent!=(int)(len-42))break;sent_count++;
  snprintf(admitted,sizeof admitted,"\nround_tx_match=0x%08X\n",seq+1);
  if(!wait_io(admitted,400,0)){record(fd,"round_wait_tx_failed",seq+1);break;}
 }
 rx_ok=received==ROUND_COUNT;
 record(fd,"rx_rounds",received);record(fd,"sent_rounds",sent_count);
 if(!rx_ok||sent_count!=ROUND_COUNT)goto done;
 tx_ok=wait_io("\npilot_worker_ready=0x00000001\n",100,0);record(fd,"udp_tx_exact",tx_ok);
 if(tx_ok){if(sceNetSyscallClose(udp)<0)tx_ok=0;udp=-1;}
 pilot_log=fd;pilot_fd=s;pilot_n=original_n;pilot_idx=idx;pilot_wifi=wifi_index;pilot_pass=0;
 if(tx_ok){
  sl_managed_loop(fd,&s,original_n,idx,wifi_index);
  if(m83_initialized){m83_proof=0;m83_ip=0;m83.phase=UI_ERROR;m83_update(1);}
  record(fd,"managed_terminal_intent",m83.wanted);resume_abort=1;tx_ok=0;
 }
 record(fd,"fresh_peer_all_pass",tx_ok&&peer_passes==1);
done:
 if(resume_abort){record(fd,"pilot_cleanup_quarantined",1);return;}
 if((parked&&(!rx_ok||!tx_ok||!nap.event||nap.event()!=resume_epoch))||(!parked&&nap.event&&nap.event()!=0)){
  resume_abort=1;record(fd,"sleep_fixture_failed_no_cleanup",1);return;
 }
 if(udp>=0)sceNetSyscallClose(udp);
 if(config_started){marker(fd,STOP_GATE,STOP_VALUE);quiesced=wait_io("\nio_result_ready=0x00000001\n",80,1);record(fd,"io_quiesced",quiesced);}
 /* Remove only our exact test alias. No IFF_DOWN (reference reported TCP disruption). */
 if(configured){if(quiesced){int r=address(s,&req);if(r==0&&own_address(&req)){int dr=sceNetSyscallIoctl(s,DEL_ADDR,&req);record(fd,"test_address_remove_rc",dr);removed=dr==0&&no_address(address(s,&req));}else removed=no_address(r);}else record(fd,"cleanup_deferred",1);}
 else removed=1;
 if(config_started){marker(fd,CLEAN_GATE,CLEAN_VALUE);worker_ok=wait_io("\nio_complete=0x00000001\n",120,1);record(fd,"io_worker_complete",worker_ok);}
 cleanup_ok=removed;for(unsigned i=0;i<4;i++)if(!target_route(fd,TEST_NET+i,wifi_index,"wlan0",0))cleanup_ok=0;
 uint32_t w=0;int wifi=query(s,"wlan0",FLAGS,&w)==0&&w==wifi_flags;
 unsigned lo=0,wi=0;int l=locate(&base,original_n,"lo0");
 int baseline=route_baseline(fd,1,&lo,&wi)&&l>=0&&lo==list_index(row(&base,l))&&wi==wifi_index;
 int an=fetch(fd,&post,"io_final_list_rc","io_final_canary"),bn=fetch(fd,&repeat,"io_final_repeat_rc","io_final_repeat_canary");
 int stable=wake_final_index(&base,original_n,&post,an,&repeat,bn,local_mac)==idx;
 int i=locate(&post,an,"other0"),j=locate(&repeat,bn,"other0");
 if(i>=0&&j>=0){const uint8_t *p=row(&post,i),*q=row(&repeat,j);record(fd,"final_mac_mask",mac_mask(p,local_mac));record(fd,"final_repeat_mac_mask",mac_mask(q,local_mac));record(fd,"final_other_index",list_index(p));record(fd,"final_repeat_other_index",list_index(q));record(fd,"final_other_058",word(p+0x58));record(fd,"final_other_05c",word(p+0x5c));record(fd,"final_repeat_058",word(q+0x58));record(fd,"final_repeat_05c",word(q+0x5c));}
 record(fd,"final_names_stable",stable_names(&post,an,&repeat,bn));record(fd,"final_indices_preserved",preserved_indices(&base,original_n,&post,an)&&preserved_indices(&base,original_n,&repeat,bn)&&preserved_indices(&post,an,&repeat,bn));
 int x=locate(&base,original_n,"wlan0"),y=locate(&post,an,"wlan0"),z=locate(&repeat,bn,"wlan0");
 int mtu=x>=0&&y>=0&&z>=0&&word(row(&base,x)+0x58)==word(row(&post,y)+0x58)&&word(row(&post,y)+0x58)==word(row(&repeat,z)+0x58)&&word(row(&base,x)+0x5c)==word(row(&post,y)+0x5c)&&word(row(&post,y)+0x5c)==word(row(&repeat,z)+0x5c);
 record(fd,"test_address_removed",removed);record(fd,"test_routes_restored",cleanup_ok);record(fd,"test_default_loop_unchanged",baseline);record(fd,"test_interfaces_stable",stable);record(fd,"test_wifi_mtu_unchanged",mtu);record(fd,"test_wifi_unchanged",wifi);record(fd,"local_io_pass",rx_ok&&tx_ok&&cleanup_ok&&wifi&&worker_ok&&quiesced&&baseline&&stable&&mtu);if(resumed_s>=0&&nap.event&&nap.event()==resume_epoch)sceNetSyscallClose(resumed_s);
}
