#ifndef VT_DRAIN_OBSERVE_H
#define VT_DRAIN_OBSERVE_H
#include <stdint.h>
typedef struct {unsigned samples,busy,not_idle,not_empty,changed,gaps,max_stable,max_gap,last_mask,all_mask,stage,last_rc;uint64_t last;} DrainObserve;
static inline void do_sample(DrainObserve *o,uint64_t now,int rc,int idle,int empty,unsigned mask,unsigned changed,unsigned stable){
 if(o->samples&&now>=o->last){uint64_t gap=now-o->last;if(gap>o->max_gap)o->max_gap=(unsigned)gap;if(gap>100)o->gaps++;}
 o->samples++;o->last=now;o->last_rc=(unsigned)rc;o->last_mask=mask;o->all_mask|=mask;
 if(rc)o->busy++;else {if(!idle)o->not_idle++;if(!empty)o->not_empty++;}
 if(changed)o->changed++;
 if(stable>o->max_stable)o->max_stable=stable;
}
#endif
