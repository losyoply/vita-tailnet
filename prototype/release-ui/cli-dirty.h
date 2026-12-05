#ifndef VT_CLI_DIRTY_H
#define VT_CLI_DIRTY_H
typedef struct { unsigned valid,focus,prereq,verified;int message; } CliVisual;
enum { CLI_ALL=1u<<8,CLI_CORE=1u<<5,CLI_ID=1u<<6,CLI_SERVICE=1u<<7,CLI_MESSAGE=1u<<9 };
static inline unsigned cli_dirty(CliVisual a,CliVisual b){
 if(!a.valid||a.focus>=5||b.focus>=5)return CLI_ALL;
 unsigned d=0;
 if(a.focus!=b.focus)d|=(1u<<a.focus)|(1u<<b.focus);
 if((a.prereq^b.prereq)&1)d|=CLI_CORE;
 if((a.prereq^b.prereq)&2)d|=CLI_ID;
 if(a.verified!=b.verified)d|=CLI_SERVICE;
 if(a.message!=b.message)d|=CLI_MESSAGE;
 return d;
}
#endif
