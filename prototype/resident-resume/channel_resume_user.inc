#include "../../resident-resume/channel_resume.h"
/* Never restore a failed pump. No socket call, no native bind, no reuse
 * of pre-wake staged packets. Exact owner envelope and monotone counters. */
int u_resume_sync(UPump *p,const ChannelResume *r,uint32_t wake,uint64_t now){
 if(!p||p->state!=2||!p->close_needed||now<p->last||!cr_valid(r,wake,p->count,p->lease,p->epoch,p->owner,p->nonce))return U_ERR;
 for(unsigned i=0;i<p->count;i++)if(r->put[i]<p->lane[i].put||r->take[i]<p->lane[i].take||r->put[i]-p->lane[i].put>1u)return U_ERR;
 for(unsigned i=0;i<p->count;i++){
  wipe(&p->lane[i].rx,sizeof(UStage));wipe(&p->lane[i].tx,sizeof(UStage));p->lane[i].put=r->put[i];p->lane[i].take=r->take[i];
 }
 wipe(&p->scratch,sizeof p->scratch);wipe(&p->bind,sizeof p->bind);p->last=now;return U_OK;
}
