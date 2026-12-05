#ifndef VT_RELEASE_UI_MODEL_H
#define VT_RELEASE_UI_MODEL_H
#include <stdint.h>
#include <string.h>
enum { UI_MAX_PEERS=32, UI_MAX_SELECTED=5 };
enum UiStatus { UI_OFF,UI_STARTING,UI_ON,UI_RECONNECTING,UI_STOPPING,UI_ERROR };
enum UiPath { UI_PATH_UNKNOWN,UI_PATH_DIRECT,UI_PATH_DERP,UI_PATH_OFFLINE,UI_PATH_LAST_DIRECT,UI_PATH_LAST_DERP };
/* An idle peer retains historical evidence, not a claim of live reachability. */
static inline unsigned ui_path_age(unsigned path,uint64_t now,uint64_t stamp){if(!stamp||now<stamp)return UI_PATH_UNKNOWN;if(now-stamp<=15000000ull)return path;if(path==UI_PATH_DIRECT)return UI_PATH_LAST_DIRECT;if(path==UI_PATH_DERP)return UI_PATH_LAST_DERP;return path;}
enum UiPage { UI_OVERVIEW,UI_DEVICES,UI_SETTINGS };
typedef struct {uint8_t key[32];char name[64];uint32_t ip;unsigned selected,path;} UiPeer;
typedef struct {unsigned page,focus,scroll,count,requested,status,preview;uint64_t generation;uint32_t ip;UiPeer peers[UI_MAX_PEERS];} UiModel;
/* Persist public peer identities, not unstable display names, addresses or
 * credentials. A missing peer stays in the saved selection until the user
 * removes it; do not silently fill its slot from a different peer. */
typedef struct {uint8_t magic[4];uint8_t count,reserved[3];uint8_t keys[UI_MAX_SELECTED][32];} UiSelection;
_Static_assert(sizeof(UiSelection)==168,"selection format v1");
static inline int ui_key_nonzero(const uint8_t key[32]){unsigned v=0;for(unsigned i=0;i<32;i++)v|=key[i];return v!=0;}
static inline int ui_selection_valid(const UiSelection *s){if(!s||memcmp(s->magic,"VTS1",4)||s->count>UI_MAX_SELECTED||s->reserved[0]||s->reserved[1]||s->reserved[2])return 0;for(unsigned i=0;i<UI_MAX_SELECTED;i++){if(i<s->count){if(!ui_key_nonzero(s->keys[i]))return 0;for(unsigned j=0;j<i;j++)if(!memcmp(s->keys[i],s->keys[j],32))return 0;}else if(ui_key_nonzero(s->keys[i]))return 0;}return 1;}
static inline int ui_selection_contains(const UiSelection *s,const uint8_t key[32]){if(!ui_selection_valid(s))return 0;for(unsigned i=0;i<s->count;i++)if(!memcmp(s->keys[i],key,32))return 1;return 0;}
static inline int ui_selection_toggle(UiSelection *s,const uint8_t key[32]){if(!ui_selection_valid(s)||!ui_key_nonzero(key))return 0;for(unsigned i=0;i<s->count;i++)if(!memcmp(s->keys[i],key,32)){for(unsigned j=i+1;j<s->count;j++)memcpy(s->keys[j-1],s->keys[j],32);memset(s->keys[--s->count],0,32);return 1;}if(s->count>=UI_MAX_SELECTED)return 0;memcpy(s->keys[s->count++],key,32);return 1;}
static inline int ui_selection_apply(UiModel *m,const UiSelection *s){if(!m||m->count>UI_MAX_PEERS||!ui_selection_valid(s))return 0;for(unsigned i=0;i<m->count;i++){if(!ui_key_nonzero(m->peers[i].key))return 0;for(unsigned j=0;j<i;j++)if(!memcmp(m->peers[i].key,m->peers[j].key,32))return 0;}for(unsigned i=0;i<m->count;i++)m->peers[i].selected=ui_selection_contains(s,m->peers[i].key);return 1;}
static inline unsigned ui_selected(const UiModel *m){unsigned n=0;for(unsigned i=0;i<m->count&&i<UI_MAX_PEERS;i++)n+=!!m->peers[i].selected;return n;}
static inline int ui_select(UiModel *m,unsigned i){if(i>=m->count||i>=UI_MAX_PEERS)return 0;if(!m->peers[i].selected&&ui_selected(m)>=UI_MAX_SELECTED)return 0;m->peers[i].selected=!m->peers[i].selected;return 1;}
/* Observations only, never assume a user command means connected. Newer
 * service snapshots win. A positive connection needs authenticated IP,
 * live selected routes and a live forwarding channel. */
static inline int ui_observe(UiModel *m,uint64_t gen,unsigned desired,unsigned phase,uint32_t ip,unsigned auth,unsigned routes,unsigned forward){
 if(m->preview||!gen||gen<m->generation||phase>UI_ERROR||desired>1)return 0;
 if(phase==UI_ON&&(!desired||!auth||!routes||!forward||(ip&0xffc00000u)!=0x64400000u))return 0;
 if((phase==UI_STARTING||phase==UI_RECONNECTING)&&!desired)return 0;
 m->generation=gen;m->requested=desired;m->status=phase;m->ip=phase==UI_ON?ip:0;
 if(phase!=UI_ON)for(unsigned i=0;i<m->count&&i<UI_MAX_PEERS;i++)m->peers[i].path=UI_PATH_UNKNOWN;
 return 1;
}
static inline const char *ui_status_text(unsigned s){switch(s){case UI_OFF:return "未連線";case UI_STARTING:return "正在連線";case UI_ON:return "已連線";case UI_RECONNECTING:return "正在重新連線";case UI_STOPPING:return "正在中斷連線";default:return "連線異常";}}
static inline const char *ui_path_text(unsigned p){switch(p){case UI_PATH_DIRECT:return "P2P 直連";case UI_PATH_DERP:return "DERP 中繼";case UI_PATH_LAST_DIRECT:return "上次 P2P 直連";case UI_PATH_LAST_DERP:return "上次 DERP 中繼";case UI_PATH_OFFLINE:return "離線";default:return "路徑未確認";}}
static inline const char *ui_peer_status_text(const UiModel *m,const UiPeer *p,unsigned verified){
 if(!p->selected)return "未選擇";
 if(!verified)return "狀態待確認";
 if(m->status!=UI_ON)return ui_status_text(m->status);
 return ui_path_text(p->path);
}
static inline const char *ui_overview_text(const UiModel *m,unsigned verified,unsigned pending){
 if(!verified)return pending?"正在確認服務":"服務狀態未確認";
 return ui_status_text(m->status);
}
#endif
