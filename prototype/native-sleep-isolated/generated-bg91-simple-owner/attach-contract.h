#ifndef VT_ATTACH_CONTRACT_H
#define VT_ATTACH_CONTRACT_H
#include <stdint.h>
#include "../../release-ui/data-layout.h"
#define REPORT VT_RUNTIME("vita-tailnet-attach-91.txt")
#define LOADER VT_RUNTIME("vita-tailnet-loader-91.txt")
#define GATE VT_RUNTIME("vita-tailnet-gate-91.txt")
#define GATE_VALUE "VT91-ARM\n"
#define ALLOC_GATE VT_RUNTIME("vita-tailnet-payloadgate-91.txt")
#define ALLOC_VALUE "VT91-PAYLOAD\n"
#define ALLOC_REPORT VT_RUNTIME("vita-tailnet-payload-91.txt")
#define IO_REPORT VT_RUNTIME("vita-tailnet-io-91.txt")
#define CONFIG_GATE VT_RUNTIME("vita-tailnet-configgate-91.txt")
#define LINK_GATE VT_RUNTIME("vita-tailnet-linkgate-91.txt")
#define RUN_GATE VT_RUNTIME("vita-tailnet-rungate-91.txt")
#define CLEAN_GATE VT_RUNTIME("vita-tailnet-cleangate-91.txt")
#define STOP_GATE VT_RUNTIME("vita-tailnet-stopgate-91.txt")
#define CONFIG_VALUE "VT91-CONFIG\n"
#define LINK_VALUE "VT91-LINK\n"
#define RUN_VALUE "VT91-RUN\n"
#define CLEAN_VALUE "VT91-CLEAN\n"
#define STOP_VALUE "VT91-STOP\n"
#define PARK_GATE VT_RUNTIME("vita-tailnet-park-91.txt")
#define PARK_VALUE "VT91-PARK\n"
#define REARM_GATE VT_RUNTIME("vita-tailnet-rearm-91.txt")
#define REARM_VALUE "VT91-REARM\n"
#define RESUME_GATE VT_RUNTIME("vita-tailnet-resume-91.txt")
#define RESUME_VALUE "VT91-RESUME\n"
#define PARK_GATE2 VT_RUNTIME("vita-tailnet-park2-91.txt")
#define REARM_GATE2 VT_RUNTIME("vita-tailnet-rearm2-91.txt")
#define RESUME_GATE2 VT_RUNTIME("vita-tailnet-resume2-91.txt")
#define MODULE "ux0:app/VTBG00003/vt_attach_bg91.skprx"
enum {D_ALLOC=4,D_FREE=6,D_RX=7,D_DEQ=8,D_EVENT=9,D_MTU=10,D_INIT=0x10,D_STOP=0x11,D_KICK=0x12,D_MCAST=0x13,D_IOCTL=0x14,D_TYPE=0x16,D_MAC=0x17,D_MAX_MTU=0x19,D_SOFTC=0x1b,D_WORDS=0x20};
static inline int eligible(uint32_t fw,uint32_t nid,int match,int resolved){return (fw==0x03700000u||fw==0x03650000u)&&nid==0xCB8F71F4u&&match&&resolved;}
static inline int unique_new(unsigned before,unsigned after){unsigned added=after&~before;if((before&~after)||!added||(added&(added-1)))return -1;for(int i=0;i<8;i++)if(added==(1u<<i))return i;return -1;}
static inline unsigned field(char *dst,const char *label,uint32_t value){unsigned n=0;const char hex[]="0123456789ABCDEF";while(*label)dst[n++]=*label++;dst[n++]='=';dst[n++]='0';dst[n++]='x';for(unsigned i=0;i<8;i++)dst[n++]=hex[(value>>(28-i*4))&15];dst[n++]='\n';return n;}
#endif
