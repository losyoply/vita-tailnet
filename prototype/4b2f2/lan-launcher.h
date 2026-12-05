/* Included after launcher marker/wait helpers. Single user-mode owner. */
#include "lan-contract.h"
#include "vita-carrier.h"
static Carrier outer;
static Mailbox user_box;
static Provision provision;
static uint8_t outer_wire[MB_PAYLOAD];
static uint32_t data_begin;
static int data_expired(void){return elapsed(data_begin,now_ms(),DATA_BUDGET_MS);}
static const OuterSpec outer_spec30={LAN_LOCAL,LAN_PEER,LAN_LOCAL_PORT,LAN_PEER_PORT,LAN_WIFI_INDEX};
static int absent_file(const char *p){SceIoStat s;return (uint32_t)sceIoGetstat(p,&s)==0x80010002u;}
static int read_provision_user(void){
 uint8_t b[PROVISION_SIZE+1];SceUID f=sceIoOpen(LAN_PROVISION,SCE_O_RDONLY,0);if(f<0)return 0;
 int n=sceIoRead(f,b,sizeof b),cl=sceIoClose(f);
 if(cl!=0||n<0||n>(int)PROVISION_SIZE)return -1;
 if(n!=PROVISION_SIZE)return 0;
 return provision_decode(b,n,&provision)?1:-1;
}
static int lan_preflight(SceUID fd,unsigned wi){
 if(wi!=LAN_WIFI_INDEX||!absent_file(LAN_DIR)||!absent_file(LAN_PROVISION)||!absent_file(LAN_PEER_READY))return 0;
 int rc=carrier_open(&outer,&outer_spec30);if(!record(fd,"outer_preflight_rc",rc)||rc!=MB_OK)return 0;
 if(!record(fd,"lan_wait_provision",1))return 0;
 int ready=0;
 uint32_t begin=now_ms();
 while(!elapsed(begin,now_ms(),PROVISION_BUDGET_MS)){
  ready=read_provision_user();if(ready)break;
  sceKernelDelayThread(100000);
 }
 if(!record(fd,"lan_provision_ready",ready)||ready!=1)return 0;
 carrier_close(&outer);
 rc=carrier_open(&outer,&outer_spec30);if(!record(fd,"outer_recheck_rc",rc)||rc!=MB_OK)return 0;
 rc=sceIoMkdir(LAN_DIR,0777);
 return record(fd,"lan_dir_rc",rc)&&rc==0&&mb_init(&user_box,provision.nonce,MB_CARRIER);
}
static int marker_is(const char *path,const char *value){
 char b[40];size_t n=strlen(value);if(n>=sizeof b)return 0;
 SceUID f=sceIoOpen(path,SCE_O_RDONLY,0);if(f<0)return 0;
 int r=sceIoRead(f,b,sizeof b),cl=sceIoClose(f);return cl==0&&r==(int)n&&!memcmp(b,value,n);
}
static int user_take(SceUID fd,size_t *n){
 uint32_t begin=now_ms();
 while(!elapsed(begin,now_ms(),STEP_BUDGET_MS)&&(user_box.next<2||!data_expired())){
  int rc=mb_receive(&user_box,LAN_DIR,outer_wire,sizeof outer_wire,n);
  if(rc==MB_OK)return record(fd,"user_take_step",user_box.next-1)&&stamp(fd,"user_take_ms");
  if(rc!=MB_PENDING){record(fd,"user_mail_error",rc);return 0;}
  sceKernelDelayThread(50000);
 }
 record(fd,"user_mail_timeout_step",user_box.next);return 0;
}
static int user_publish(SceUID fd,const uint8_t *p,size_t n){if(user_box.next>=2&&data_expired())return 0;int rc=mb_publish(&user_box,LAN_DIR,p,n);return record(fd,"user_mail_publish_rc",rc)&&stamp(fd,"user_publish_ms")&&rc==MB_OK;}
static int outer_send_step(SceUID fd){
 size_t n=0;
 if(data_expired()||!user_take(fd,&n)||data_expired()||!stamp(fd,"outer_send_begin_ms"))return 0;
 int rc=carrier_send(&outer,outer_wire,n);
 return record(fd,"outer_send_step",user_box.next-1)&&record(fd,"outer_send_rc",rc)&&record(fd,"outer_syscall_rc",outer.raw_rc)&&record(fd,"outer_fault_stage",outer.stage)&&stamp(fd,"outer_send_end_ms")&&rc==MB_OK;
}
static int outer_recv_step(SceUID fd){
 size_t n=0;int rc=MB_PENDING;
 uint32_t begin=now_ms();record(fd,"outer_receive_begin_ms",begin);
 while(!elapsed(begin,now_ms(),STEP_BUDGET_MS)&&!data_expired()){
  rc=carrier_receive(&outer,outer_wire,sizeof outer_wire,&n);
  if(rc!=MB_PENDING)break;
  sceKernelDelayThread(50000);
 }
 return record(fd,"outer_receive_step",user_box.next)&&record(fd,"outer_receive_rc",rc)&&record(fd,"outer_syscall_rc",outer.raw_rc)&&record(fd,"outer_fault_stage",outer.stage)&&stamp(fd,"outer_receive_end_ms")&&rc==MB_OK&&user_publish(fd,outer_wire,n);
}
static int lan_ready(SceUID fd){
 size_t n=0;
 if(!user_take(fd,&n)||n!=32||!user_publish(fd,provision.peer_key,32)||!record(fd,"carrier_wait_peer_ready",1))return 0;
 int ok=0;uint32_t begin=now_ms();while(!elapsed(begin,now_ms(),75000)){if(marker_is(LAN_PEER_READY,LAN_READY_VALUE)){ok=1;break;}sceKernelDelayThread(100000);}
 return record(fd,"carrier_peer_ready",ok)&&ok;
}
