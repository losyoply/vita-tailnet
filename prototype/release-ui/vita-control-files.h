#ifndef VT_CONTROL_FILES_H
#define VT_CONTROL_FILES_H
#include <psp2/io/fcntl.h>
#include <psp2/io/stat.h>
#include <stdio.h>
#include "control.h"
#include "data-layout.h"
#define CT_DIR VT_CONTROL_DIR
static inline int ct_mkdir(void){int rc=sceIoMkdir(CT_DIR,0777);SceIoStat st={0};return rc>=0||sceIoGetstat(CT_DIR,&st)>=0;}
static inline int ct_read_file(const char *kind,unsigned slot,void *out,size_t n){char p[96];snprintf(p,sizeof p,CT_DIR "/%s.%u",kind,slot);SceUID fd=sceIoOpen(p,SCE_O_RDONLY,0);if(fd<0)return (uint32_t)fd==0x80010002u?0:-1;uint8_t extra;int got=sceIoRead(fd,out,n),tail=sceIoRead(fd,&extra,1),closed=sceIoClose(fd);return got==(int)n&&tail==0&&closed>=0?1:-1;}
static inline int ct_write_file(const char *kind,uint64_t seq,const void *data,size_t n){char p[96];snprintf(p,sizeof p,CT_DIR "/%s.%u",kind,(unsigned)(seq&1));if(!ct_mkdir())return 0;SceUID fd=sceIoOpen(p,SCE_O_WRONLY|SCE_O_CREAT|SCE_O_TRUNC,0666);if(fd<0)return 0;int rc=sceIoWrite(fd,data,n),sync=sceIoSyncByFd(fd,0),close=sceIoClose(fd);return rc==(int)n&&sync>=0&&close>=0;}
static inline int ct_load_config(CtConfig *out){CtConfig a={0},b={0};int x=ct_read_file("selection",0,&a,sizeof a),y=ct_read_file("selection",1,&b,sizeof b);int va=x==1&&ct_config_valid(&a),vb=y==1&&ct_config_valid(&b);if(va||vb){*out=va&&(!vb||a.seq>b.seq)?a:b;return 1;}if(x||y)return -1;memset(out,0,sizeof *out);memcpy(out->selected.magic,"VTS1",4);return 0;}
static inline int ct_save_config(CtConfig *out,const UiSelection *s){if(!ui_selection_valid(s)||out->seq==UINT64_MAX)return 0;CtConfig next={.seq=out->seq+1,.selected=*s};ct_config_seal(&next);if(!ct_write_file("selection",next.seq,&next,sizeof next))return 0;*out=next;return 1;}
static inline int ct_read_status(CtStatus *out,const CtClient *c,uint64_t now){CtStatus a,b;int x=ct_read_file("status",0,&a,sizeof a),y=ct_read_file("status",1,&b,sizeof b);int va=x==1&&ct_status_valid(&a)&&ct_recent(now,a.stamp)&&a.client==c->client&&a.ack==c->request&&(!c->instance||a.instance==c->instance),vb=y==1&&ct_status_valid(&b)&&ct_recent(now,b.stamp)&&b.client==c->client&&b.ack==c->request&&(!c->instance||b.instance==c->instance);if(!va&&!vb)return 0;*out=va&&(!vb||a.seq>b.seq)?a:b;return 1;}
/* Boot-relative sequence and timestamps cannot order different service
 * instances. Use filesystem mtime across instances, and never authorize
 * requests from this display-only fallback. */
static inline int ct_timecmp(const SceDateTime *a,const SceDateTime *b){const unsigned x[]={a->year,a->month,a->day,a->hour,a->minute,a->second,a->microsecond},y[]={b->year,b->month,b->day,b->hour,b->minute,b->second,b->microsecond};for(unsigned i=0;i<7;i++)if(x[i]!=y[i])return x[i]>y[i]?1:-1;return 0;}
static inline int ct_read_catalog(CtStatus *out){CtStatus a,b;int x=ct_read_file("status",0,&a,sizeof a),y=ct_read_file("status",1,&b,sizeof b);int va=x==1&&ct_status_valid(&a),vb=y==1&&ct_status_valid(&b);if(!va&&!vb)return 0;int use_a=va&&!vb;if(va&&vb){if(a.instance==b.instance)use_a=a.seq>b.seq;else{SceIoStat sa={0},sb={0};int aa=sceIoGetstat(CT_DIR "/status.0",&sa),bb=sceIoGetstat(CT_DIR "/status.1",&sb);use_a=aa>=0&&(bb<0||ct_timecmp(&sa.st_mtime,&sb.st_mtime)>0);}}*out=use_a?a:b;return 1;}
static inline int ct_read_request(CtRequest *out,uint64_t now){CtRequest a,b;int x=ct_read_file("request",0,&a,sizeof a),y=ct_read_file("request",1,&b,sizeof b);int va=x==1&&ct_request_valid(&a)&&ct_recent(now,a.issued),vb=y==1&&ct_request_valid(&b)&&ct_recent(now,b.issued);if(!va&&!vb)return 0;*out=va&&(!vb||a.issued>b.issued||(a.issued==b.issued&&a.seq>b.seq))?a:b;return 1;}
#endif
