#ifndef VT_LOGIN_PROTOCOL_H
#define VT_LOGIN_PROTOCOL_H
/* Private, transient login IPC. The QR and validated authorization URL
 * are sensitive: never log, remotely inspect, or dump this record. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#define VT_LOGIN_MAGIC 0x324c5456u
#define VT_LOGIN_COMMAND_MAGIC 0x32435456u
#define VT_LOGIN_URL_BYTES 160u
#define VT_LOGIN_MAX_SIDE 57u
#define VT_LOGIN_QR_BYTES ((VT_LOGIN_MAX_SIDE*VT_LOGIN_MAX_SIDE+7u)/8u)
enum { VL_WAIT=1,VL_QR,VL_AUTHORIZED,VL_FAILED,VL_CANCELLED,VL_SERVICE,VL_UNCERTAIN,VL_CANCELLING,VL_SIGNED_OUT,VL_REBOOT_REQUIRED };
enum { VLC_ENROLL=1,VLC_OPEN_SERVICE,VLC_CANCEL,VLC_PROMOTE,VLC_SIGNOUT };
typedef struct {uint32_t magic,crc;uint64_t session,seq,stamp;uint32_t phase,side;uint8_t qr[VT_LOGIN_QR_BYTES];uint8_t reserved[9];char url[VT_LOGIN_URL_BYTES];} VLoginStatus;
typedef struct {uint32_t magic,crc;uint64_t session,seq,stamp;uint32_t ticket,action;} VLoginCommand;
_Static_assert(sizeof(VLoginStatus)==616,"login status wire size");
_Static_assert(offsetof(VLoginStatus,qr)==40&&offsetof(VLoginStatus,reserved)==447,"login status wire offsets");
_Static_assert(offsetof(VLoginStatus,url)==456&&sizeof(VLoginCommand)==40,"login IPC layout");
static inline uint32_t vl_crc_bytes(const void *p0,size_t n){const uint8_t *p=p0;uint32_t c=~0u;for(size_t i=0;i<n;i++){uint8_t x=i>=4&&i<8?0:p[i];c^=x;for(unsigned j=0;j<8;j++)c=(c>>1)^(0xedb88320u&-(c&1u));}return ~c;}
static inline uint32_t vl_crc(const VLoginStatus *s){return vl_crc_bytes(s,sizeof *s);}
static inline void vl_seal(VLoginStatus *s){s->magic=VT_LOGIN_MAGIC;s->crc=vl_crc(s);}
static inline int vl_url_valid(const char url[VT_LOGIN_URL_BYTES]){static const char prefix[]="https://login.tailscale.com/a/";size_t i=sizeof prefix-1;if(memcmp(url,prefix,i))return 0;size_t start=i;for(;i<VT_LOGIN_URL_BYTES&&url[i];i++){unsigned c=(unsigned char)url[i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_'))return 0;}if(i==start||i-start>128||i==VT_LOGIN_URL_BYTES)return 0;for(;i<VT_LOGIN_URL_BYTES;i++)if(url[i])return 0;return 1;}
static inline void vl_command_seal(VLoginCommand *c){c->magic=VT_LOGIN_COMMAND_MAGIC;c->crc=vl_crc_bytes(c,sizeof *c);}
static inline int vl_command_valid(const VLoginCommand *c,uint64_t now){return c&&c->magic==VT_LOGIN_COMMAND_MAGIC&&c->crc==vl_crc_bytes(c,sizeof *c)&&c->session&&c->seq&&c->ticket&&c->stamp&&c->stamp<=now&&c->action>=VLC_ENROLL&&c->action<=VLC_SIGNOUT;}
static inline int vl_initial(const VLoginCommand *c,unsigned ticket,uint64_t now){return vl_command_valid(c,now)&&c->ticket==ticket&&c->seq==1&&now-c->stamp<=15000000ull&&(c->action==VLC_ENROLL||c->action==VLC_OPEN_SERVICE||c->action==VLC_SIGNOUT);}
static inline int vl_next(const VLoginCommand *c,const VLoginCommand *old,uint64_t now){return old->action!=VLC_SIGNOUT&&vl_command_valid(c,now)&&c->ticket==old->ticket&&c->session==old->session&&old->seq!=UINT64_MAX&&c->seq==old->seq+1&&c->stamp>=old->stamp&&now-c->stamp<=15000000ull&&(c->action==VLC_CANCEL||c->action==VLC_PROMOTE);}
static inline int vl_valid(const VLoginStatus *s,uint64_t session,uint64_t last_seq,uint64_t now){
 if(!s||!session||s->magic!=VT_LOGIN_MAGIC||s->crc!=vl_crc(s)||s->session!=session||!s->seq||s->seq<=last_seq||!s->stamp||s->stamp>now||now-s->stamp>5000000ull||s->phase<VL_WAIT||s->phase>VL_REBOOT_REQUIRED)return 0;
 for(unsigned i=0;i<sizeof s->reserved;i++)if(s->reserved[i])return 0;
 unsigned used=0;
 if(s->phase==VL_QR){if(s->side<21||s->side>VT_LOGIN_MAX_SIDE||(s->side-21)%4||!vl_url_valid(s->url))return 0;used=s->side*s->side;}
 else {if(s->side)return 0;for(unsigned i=0;i<sizeof s->url;i++)if(s->url[i])return 0;}
 for(unsigned i=used;i<VT_LOGIN_QR_BYTES*8u;i++)if(s->qr[i/8]&(1u<<(i%8)))return 0;
 return 1;
}
static inline int vl_pixel(const VLoginStatus *s,unsigned x,unsigned y){if(!s||s->phase!=VL_QR||s->side>VT_LOGIN_MAX_SIDE||x>=s->side||y>=s->side)return 0;unsigned i=y*s->side+x;return (s->qr[i/8]>>(i%8))&1u;}
#endif
