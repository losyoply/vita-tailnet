#include "contract.h"
#include "scheduler.h"
#include <assert.h>
extern int pv_prepare(const PV *,uint8_t[PUB_SIZE]);
extern int cfg_remote_init(unsigned,uint32_t,const uint8_t *);
extern void cfg_remote_close(void);
extern int cfg_remote_recv(unsigned,const uint8_t *,size_t,uint8_t *,size_t,size_t *,int *);
static GManager g;static struct mp_node tmp;
int main(void){PV p={.nonce={1}};uint8_t out[PUB_SIZE],sk[2][32]={{23},{37}};assert(pv_prepare(&p,out)==EINVAL);for(unsigned i=0;i<2;i++){assert(mp_init_key(&tmp,PV_A+i,sk[i])==0);memcpy(p.keys[i],tmp.pub,32);mp_fini(&tmp);}assert(pv_prepare(&p,out)==0&&cfg_ready()&&cfg_peer_count()==2&&cfg_local_ip()==PV_LOCAL);assert(!memcmp(out,"V41K",4)&&!memcmp(out+4,p.nonce,16));uint8_t pub[32];memcpy(pub,out+20,32);assert(pv_prepare(&p,out)==EINVAL&&cfg_ready());for(unsigned i=0;i<2;i++){assert(cfg_remote_init(i,PV_A+i,sk[i])==0);assert(cfg_allowed(PV_A+i,MP_IN,6,6001+i)&&cfg_allowed(PV_A+i,MP_OUT,17,5001+i)&&!cfg_allowed(PV_A+i,MP_OUT,6,5002-i));}
 struct vr_plan r={.pending={{PV_A,PV_LOCAL,7,1},{PV_B,PV_LOCAL,7,1}},.count=2,.owner=1,.ready=1};assert(gm_start(&g,&r)==0);unsigned seen=0;for(unsigned j=0;j<20&&seen!=3;j++){GEvent e={0};assert(gm_step(&g,&r,j,&e)==0);if(e.event.kind==MC_NONE)continue;assert(e.event.kind==MC_WIRE&&e.event.len==148&&gm_current(&g,&r,&e));unsigned i=e.event.ip-PV_A;assert(i<2&&!(seen&(1u<<i)));uint8_t response[MP_WIRE_MAX];size_t n=0;int kind=-1;assert(cfg_remote_recv(i,e.event.bytes,e.event.len,response,sizeof response,&n,&kind)==0&&kind==1&&n==92);assert(gm_receive(&g,&r,p.keys[i],response,n,j,&e)==0&&e.event.kind==MC_WIRE&&e.event.len==32);assert(cfg_remote_recv(i,e.event.bytes,e.event.len,response,sizeof response,&n,&kind)==0&&kind==0&&n==0);seen|=1u<<i;}assert(seen==3);gm_stop(&g);cfg_remote_close();cfg_close();assert(pv_prepare(&p,out)==0&&memcmp(pub,out+20,32));cfg_close();puts("PASS genuine host random keys, exact peer policies, two authenticated handshakes, distinct new key");return 0;}
