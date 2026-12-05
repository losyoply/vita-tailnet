#ifndef VT_RESUME_GATE_H
#define VT_RESUME_GATE_H
#include <stdint.h>
/* Read-only timing indication; never authorizes network or route reuse.
 * A wall-clock discontinuity may be a clock adjustment: conservative
 * session retirement is safe even if it wasn't a hardware suspend. */
typedef struct {uint64_t wall,mono;unsigned valid;} ResumeClock;
static inline unsigned resume_sample(ResumeClock *s,uint64_t wall,uint64_t mono,int ok){
 if(!ok){s->valid=0;return 0;}
 if(!s->valid){*s=(ResumeClock){wall,mono,1};return 0;}
 uint64_t oldw=s->wall,oldm=s->mono;
 *s=(ResumeClock){wall,mono,1};
 if(wall<oldw||mono<oldm)return 1;
 uint64_t dw=wall-oldw,dm=mono-oldm;
 if(dw>2000000ULL&&dw>dm&&dw-dm>2000000ULL)return 2;
 if(dm>5000000ULL||dw>5000000ULL)return 3;
 return 0;
}
#endif
