#ifndef VT_BG_DIAG_H
#define VT_BG_DIAG_H
#include <stdint.h>
#include <string.h>
#define BG_PORT 49370
#define BG_MAGIC 0x56424731u
enum {BG_C=1,BG_RUST,BG_PROCESS,BG_NET,BG_ID,BG_KEY,BG_UPGRADE,BG_NOISE,BG_EARLY,BG_HTTP2,BG_AUTH,BG_MAP,BG_PEER,BG_DERP,BG_PONG,BG_HOME,BG_RETAIN,BG_BEAT,BG_PASS,BG_ID_ERR,BG_INIT_ERR,BG_STATE_ERR,BG_EXIT,BG_NETWORK_MAP,BG_CONTROL_ERR,BG_RELAY_ERR,BG_WIRE_HANDSHAKE,BG_WIRE_ECHO,BG_WIRE_PASS,BG_WIRE_ERR,BG_WIRE_REKEY,BG_ROUTE_RC,BG_ROUTE_MASK,BG_ROUTE_DETAIL,BG_MAX=BG_ROUTE_DETAIL};
typedef struct {uint32_t magic,pid,seq,stage,value;} BGMessage;
typedef struct {uint32_t pid,seq;} BGSeen;
static inline int bg_accept(BGSeen *s,const BGMessage *m,size_t n){
 if(n!=sizeof *m||m->magic!=BG_MAGIC||!m->pid||!m->seq||m->stage<BG_C||m->stage>BG_MAX)return 0;
 if(s->pid&&s->pid!=m->pid)return 0;
 if(m->seq<=s->seq)return 0;
 s->pid=m->pid;s->seq=m->seq;return 1;
}
static inline int bg_prefix(const uint8_t *p,size_t n,const char *s){size_t z=strlen(s);return n>=z&&!memcmp(p,s,z);}
static inline uint32_t bg_hex(const uint8_t *p,size_t n){
 uint32_t x=0;if(n<8)return UINT32_MAX;
 for(unsigned i=0;i<8;i++){
  unsigned c=p[i];if(c>='0'&&c<='9')c-='0';else if(c>='a'&&c<='f')c=c-'a'+10;else return UINT32_MAX;
  x=(x<<4)|c;
 }return x;
}
static inline unsigned bg_stage(const uint8_t *p,size_t n,uint32_t *value){
 static const struct {const char *tag;unsigned code;} tags[]={
 {"BG_RUST_ENTER",BG_RUST},{"BG_PROCESS ",BG_PROCESS},{"NET_READY",BG_NET},{"EXISTING_IDENTITY_READY",BG_ID},
 {"CONTROL_KEY_OK",BG_KEY},{"CONTROL_UPGRADE_OK",BG_UPGRADE},{"CONTROL_NOISE_OK",BG_NOISE},{"CONTROL_EARLY_OK",BG_EARLY},
 {"HTTP2_OPEN",BG_HTTP2},{"REGISTER_AUTHORIZED",BG_AUTH},{"NETMAP_REQUEST",BG_MAP},{"WG_TARGET_MAP_VERIFIED",BG_PEER},
 {"DERP_AUTHENTICATED ",BG_DERP},{"DERP_PONG_MATCH ",BG_PONG},{"HOME_DERP_UPDATE_ACK",BG_HOME},{"BG_RETAIN_BEGIN",BG_RETAIN},
 {"BG_NETWORK_MAP_READY",BG_NETWORK_MAP},{"BG_HEARTBEAT ",BG_BEAT},{"BG_ACCEPTANCE_PASS",BG_PASS},{"BG_WIRE_HANDSHAKE",BG_WIRE_HANDSHAKE},{"BG_WIRE_ECHO",BG_WIRE_ECHO},{"BG_WIRE_PASS",BG_WIRE_PASS},{"BG_WIRE_REKEY",BG_WIRE_REKEY}};
 *value=0;
 for(unsigned i=0;i<sizeof tags/sizeof tags[0];i++)if(bg_prefix(p,n,tags[i].tag))return tags[i].code;
 static const struct {const char *tag;unsigned code;} err[]={{"BG_ROUTE_RC=",BG_ROUTE_RC},{"BG_ROUTE_MASK=",BG_ROUTE_MASK},{"BG_ROUTE_DETAIL=",BG_ROUTE_DETAIL},{"BG_WIRE_ERR=",BG_WIRE_ERR},{"BG_CONTROL_ERR=",BG_CONTROL_ERR},{"BG_RELAY_ERR=",BG_RELAY_ERR},{"BG_ID_OPEN_RC=",BG_ID_ERR},{"BG_NET_INIT_RC=",BG_INIT_ERR},{"BG_NET_STATE_RC=",BG_STATE_ERR}};
 for(unsigned i=0;i<sizeof err/sizeof err[0];i++)if(bg_prefix(p,n,err[i].tag)){size_t z=strlen(err[i].tag);*value=bg_hex(p+z,n-z);return err[i].code;}
 return 0;
}
static inline const char *bg_name(unsigned stage){
 static const char *const names[]={"unknown","C entry","Rust entry","Rust process","network ready","identity ready","control key","control upgrade","Noise handshake","control early","HTTP2","authorized","map request","peer verified","DERP authenticated","DERP pong","home DERP","retaining","heartbeat","600s passed","identity open error","net init error","net state error","service return","network map ready","control error","DERP error","WireGuard authenticated","encrypted echo","wire test passed","wire error","WireGuard rekey","route preflight rc","route other mask","route detail"};
 return stage<=BG_MAX?names[stage]:names[0];
}
#endif
