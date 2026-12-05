#ifndef VT_SERVICE_UI_FILES_H
#define VT_SERVICE_UI_FILES_H
#include "ui-control.h"
#include "../release-ui/vita-control-files.h"
#include <psp2/kernel/rng.h>
#include <psp2/kernel/threadmgr.h>
/* Transitional local mailbox adapter. The actual native service must
 * supply RPBackend, current authenticated peer list and a durable
 * selection transaction. Never synthesize connected observations. */
typedef struct {ServiceControl ctl;CtConfig cfg;uint64_t last_pub;RSView last_view;unsigned initialized;} ServiceFiles;
static inline int sf_init(ServiceFiles *f){memset(f,0,sizeof *f);uint64_t cookie=0;int rc=ct_load_config(&f->cfg);if(rc<0||sceKernelGetRandomNumber(&cookie,sizeof cookie)<0||!cookie)return 0;f->initialized=sc_init(&f->ctl,cookie,&f->cfg.selected);return f->initialized;}
/* apply must perform a verified, durable selection transaction, including
 * quiescing old routes when necessary. Failed transaction leaves old
 * selection in effect. This adapter does not pretend to supply apply. */
static inline int sf_tick(ServiceFiles *f,ReleaseRunner *r,const UiPeer *peers,unsigned count,CtSelect apply,void *ctx){if(!f||!f->initialized||!r||!r->initialized)return 0;uint64_t now=sceKernelGetSystemTimeWide();CtRequest q;uint64_t old_ack=f->ctl.ack,old_client=f->ctl.client;
 if(ct_read_request(&q,now))(void)sc_request(&f->ctl,r,&q,now,apply,ctx);
 RSView v=rp_tick(r,now/1000u);if(!f->ctl.client)return 1;
 if(f->ctl.ack==old_ack&&f->ctl.client==old_client&&v.revision==f->last_view.revision&&v.state==f->last_view.state&&now-f->last_pub<1000000ull)return 1;
 CtStatus st;if(!sc_snapshot(&f->ctl,v,peers,count,now,&st)||!ct_write_file("status",st.seq,&st,sizeof st))return 0;f->last_view=v;f->last_pub=now;return 1;}
#endif
