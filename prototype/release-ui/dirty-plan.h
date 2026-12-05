#ifndef VT_DIRTY_PLAN_H
#define VT_DIRTY_PLAN_H
#include "model.h"
/* Pure presentation diff. No frame allocation, GPU or service operations. */
enum { UD_HEADER=1,UD_CONTENT=2,UD_NAV=4,UD_OVERVIEW=8,UD_COUNT=16,UD_LIST=32,UD_MESSAGE=64,UD_FOCUS=128 };
typedef struct {unsigned flags,rows;} UiDirty;
static inline int ud_peer(const UiModel *a,const UiPeer *p,unsigned av,const UiModel *b,const UiPeer *q,unsigned bv){return strcmp(p->name,q->name)||p->selected!=q->selected||strcmp(ui_peer_status_text(a,p,av),ui_peer_status_text(b,q,bv));}
static inline UiDirty ud_plan(const UiModel *a,const UiModel *b,int am,int bm,unsigned av,unsigned bv,unsigned ap,unsigned bp,unsigned ac,unsigned bc){
 UiDirty d={0,0};
 if(am<0||a->preview!=b->preview){d.flags=UD_HEADER|UD_CONTENT|UD_NAV;return d;}
 if(a->page!=b->page){d.flags=UD_CONTENT|UD_NAV;return d;}
 if(am!=bm)d.flags|=UD_MESSAGE;
 if(b->page==UI_SETTINGS){if(a->focus!=b->focus)d.flags|=UD_FOCUS;return d;}
 if(b->page==UI_OVERVIEW){
  if(a->status!=b->status||a->ip!=b->ip||a->requested!=b->requested||av!=bv||ap!=bp||ac!=bc)d.flags|=UD_OVERVIEW;
  if(ui_selected(a)!=ui_selected(b))d.flags|=UD_COUNT;
  unsigned ai=0,bi=0;
  for(unsigned j=0;j<5;j++){
   while(ai<a->count&&!a->peers[ai].selected)ai++;
   while(bi<b->count&&!b->peers[bi].selected)bi++;
   if(ai==a->count||bi==b->count){if((ai==a->count)!=(bi==b->count))d.flags|=UD_LIST;}
   else {if(ud_peer(a,&a->peers[ai],av,b,&b->peers[bi],bv))d.rows|=1u<<j;ai++;bi++;}
  }
  return d;
 }
 if(ui_selected(a)!=ui_selected(b)||av!=bv)d.flags|=UD_COUNT;
 if(a->scroll!=b->scroll||a->count!=b->count||(!b->count&&av!=bv)){d.flags|=UD_LIST;return d;}
 for(unsigned j=0;j<5&&b->scroll+j<b->count;j++){
  unsigned i=b->scroll+j;
  if(ud_peer(a,&a->peers[i],av,b,&b->peers[i],bv))d.rows|=1u<<j;
 }
 if(a->focus!=b->focus)d.flags|=UD_FOCUS;
 return d;
}
#endif
