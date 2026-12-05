#ifndef VT_PACKET_META_H
#define VT_PACKET_META_H
#include "mem-query.h"
/* Reference ABI candidates only. Mapping coverage does not establish object extent. */
enum { PM_OK=1,PM_BAD_INPUT=2,PM_HEADER_MAP=3,PM_HEADER_READ=4,PM_LENGTH=5,PM_SEG_MAP=6,PM_SEG_READ=7,PM_DATA_BOUNDS=8,PM_DATA_MAP=9,PM_CHANGED=10 };
typedef int (*pm_map_fn)(void *,uintptr_t,uint32_t);
typedef int (*pm_read_fn)(void *,uintptr_t,uint32_t *);
typedef struct { uint32_t length,segment_span,read_count; uintptr_t segment,data; } PmObservation;
static inline int disjoint(uintptr_t a,uint32_t an,uintptr_t b,uint32_t bn){return span_ok(a,an)&&span_ok(b,bn)&&(a<=b?b-a>=an:a-b>=bn);}
static inline int pm_read(pm_read_fn fn,void *ctx,uintptr_t a,uint32_t *v,PmObservation *o){o->read_count++;return fn(ctx,a,v);}
static inline int packet_meta(uintptr_t p,uint32_t requested,pm_map_fn map,pm_read_fn read,void *ctx,PmObservation *o){
 if(!o)return PM_BAD_INPUT;
 *o=(PmObservation){0};if(!map||!read||(requested!=0&&requested!=64&&requested!=128&&requested!=256&&requested!=512&&requested!=1024&&requested!=1434)||!span_ok(p,0x24))return PM_BAD_INPUT;
 uint32_t len=0,seg=0,data=0,end=0,v=0;
 if(!map(ctx,p,0x24))return PM_HEADER_MAP;
 if(!pm_read(read,ctx,p+8,&len,o)||!pm_read(read,ctx,p+0x20,&seg,o))return PM_HEADER_READ;
 int tx=requested==0;if(tx){if(len<14||len>1434)return PM_LENGTH;requested=len;}else if(len>requested)return PM_LENGTH;
 if(!disjoint(p,0x24,seg,0x10)||!map(ctx,seg,0x10))return PM_SEG_MAP;
 if(!pm_read(read,ctx,(uintptr_t)seg+8,&data,o)||!pm_read(read,ctx,(uintptr_t)seg+0xc,&end,o))return PM_SEG_READ;
 if(end<data||end-data>requested||(tx&&end-data!=len)||!span_ok(data,requested)||!disjoint(p,0x24,data,requested)||!disjoint(seg,0x10,data,requested))return PM_DATA_BOUNDS;
 if(!map(ctx,data,requested))return PM_DATA_MAP;
 /* Recheck both header spans before the four repeat reads. Never read payload. */
 if(!map(ctx,p,0x24)||!map(ctx,seg,0x10))return PM_CHANGED;
 if(!pm_read(read,ctx,p+8,&v,o)||v!=len||!pm_read(read,ctx,p+0x20,&v,o)||v!=seg||!pm_read(read,ctx,(uintptr_t)seg+8,&v,o)||v!=data||!pm_read(read,ctx,(uintptr_t)seg+0xc,&v,o)||v!=end)return PM_CHANGED;
 o->length=len;o->segment_span=end-data;o->segment=seg;o->data=data;return PM_OK;
}
#endif
