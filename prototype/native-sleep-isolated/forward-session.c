#include "forward-session.h"
#include "probe.h"
#include <errno.h>
static int equal(FFToken a,FFToken b){return a.serial==b.serial&&a.native==b.native&&a.shell==b.shell;}
static int tail(uint32_t a){return (a&0xffc00000u)==0x64400000u;}
static int live(FreshForward *f){return f->state==FF_LIVE&&f->io.ready(f->io.ctx,f->token)==1;}
static int guard(void *v,uint64_t owner){FreshForward *f=v;return owner==f->token.serial&&live(f);}
static int pull(void *v,uint8_t *p,size_t cap,size_t *n){FreshForward *f=v;*n=0;if(!live(f))return ESTALE;return f->io.pull(f->io.ctx,f->token,p,cap,n);}
static int inject(void *v,const uint8_t *p,size_t n){FreshForward *f=v;if(!live(f))return ESTALE;return f->io.inject(f->io.ctx,f->token,p,n);}
static int offer(void *v,const uint8_t *p,size_t n){FreshForward *f=v;if(!live(f))return ESTALE;return f->io.offer(f->io.ctx,f->token,p,n);}
static int take(void *v,unsigned i,uint8_t *p,size_t cap,size_t *n){FreshForward *f=v;*n=0;if(!live(f))return ESTALE;return f->io.take(f->io.ctx,f->token,i,p,cap,n);}
int ff_start(FreshForward *f,const FFBackend *io,FFToken t,uint32_t own,const uint8_t lm[6],const uint32_t peers[ME_N],const uint8_t pm[ME_N][6],unsigned count,uint64_t now){
 if(!f||!io||!io->ready||!io->retired||!io->pull||!io->inject||!io->offer||!io->take||!lm||!peers||!pm||!count||count>ME_N||!t.serial||t.shell<0||!tail(own))return EINVAL;
 if(f->state!=FF_IDLE&&f->state!=FF_PARKED)return EBUSY;
 if(f->state==FF_IDLE){if(t.native||t.shell)return ESTALE;}
 else if(t.serial<=f->token.serial||!np_real_wake(f->token.native,t.native)||t.shell<=f->token.shell||(t.shell&3)!=2)return ESTALE;
 for(unsigned i=0;i<count;i++){if(!tail(peers[i])||peers[i]==own)return EINVAL;for(unsigned j=0;j<i;j++)if(peers[i]==peers[j])return EINVAL;}
 if(io->ready(io->ctx,t)!=1)return EACCES;
 /* All previous plaintext buffers were wiped by me_stop. Retire proof
  * must precede replacing the backend or publishing a newer generation. */
 f->io=*io;f->token=t;f->state=FF_LIVE;memset(&f->edge,0,sizeof f->edge);
 MEIO edge={f,guard,pull,inject,offer,take};
 int rc=me_start_count(&f->edge,&edge,t.serial,own,lm,peers,pm,count,now);
 if(rc){me_stop(&f->edge);f->state=FF_RETIRING;}
 return rc;
}
int ff_park(FreshForward *f,FFToken t){
 if(!f||!equal(t,f->token))return ESTALE;
 if(f->state==FF_RETIRING)return 0;
 if(f->state!=FF_LIVE)return EINVAL;
 f->state=FF_RETIRING;me_stop(&f->edge);return 0;
}
int ff_step(FreshForward *f,FFToken t,uint64_t now){
 if(!f||!equal(t,f->token)||f->state!=FF_LIVE)return ESTALE;
 if(!live(f)){ff_park(f,t);return ESTALE;}
 int rc=me_step(&f->edge,now);if(rc||!live(f)){ff_park(f,t);return rc?rc:ESTALE;}
 return 0;
}
int ff_retire(FreshForward *f,FFToken t){
 if(!f||!equal(t,f->token)||f->state!=FF_RETIRING)return ESTALE;
 if(f->io.retired(f->io.ctx,t)!=1)return EBUSY;
 f->state=FF_PARKED;return 0;
}
