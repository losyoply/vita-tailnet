#include "model.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 for(unsigned k=0;k<10000;k++){
  UiModel m={.count=8};assert(m.status==UI_OFF&&!m.requested);
  for(unsigned i=0;i<5;i++)assert(ui_select(&m,i));assert(!ui_select(&m,5));assert(ui_selected(&m)==5);assert(ui_select(&m,1)&&ui_select(&m,5));assert(!ui_select(&m,32));
  assert(ui_observe(&m,1,1,UI_STARTING,0,0,0,0));assert(!ui_observe(&m,2,1,UI_ON,0x64400101,1,1,0));assert(m.status==UI_STARTING);
  assert(ui_observe(&m,2,1,UI_ON,0x64400101,1,1,1));m.peers[0].path=UI_PATH_DIRECT;
  assert(ui_observe(&m,3,1,UI_RECONNECTING,0,0,0,0)&&!m.ip&&m.peers[0].path==UI_PATH_UNKNOWN);assert(!ui_observe(&m,2,1,UI_ON,0x64400101,1,1,1));
  assert(!ui_observe(&m,4,0,UI_RECONNECTING,0,0,0,0));assert(ui_observe(&m,4,0,UI_STOPPING,0,0,0,0));assert(ui_observe(&m,5,0,UI_OFF,0,0,0,0));m.preview=1;assert(!ui_observe(&m,6,1,UI_ON,0x64400101,1,1,1));
  UiSelection s={.magic={'V','T','S','1'}};for(unsigned i=0;i<m.count;i++)m.peers[i].key[0]=i+1;
  for(unsigned i=0;i<5;i++)assert(ui_selection_toggle(&s,m.peers[i].key));assert(!ui_selection_toggle(&s,m.peers[5].key));assert(ui_selection_apply(&m,&s));assert(ui_selected(&m)==5);
  UiPeer tmp=m.peers[0];m.peers[0]=m.peers[6];m.peers[6]=tmp;assert(ui_selection_apply(&m,&s)&&!m.peers[0].selected&&m.peers[6].selected);
  m.count=6;assert(ui_selection_apply(&m,&s)&&ui_selected(&m)==4&&s.count==5);assert(!ui_selection_toggle(&s,m.peers[0].key));assert(ui_selection_toggle(&s,tmp.key));assert(ui_selection_toggle(&s,m.peers[0].key));assert(ui_selection_apply(&m,&s)&&ui_selected(&m)==5);
  s.reserved[0]=1;assert(!ui_selection_valid(&s)&&!ui_selection_apply(&m,&s));
 }
 puts("RELEASE_UI_MODEL_PASS 10000 cycles: manual start default, five-peer cap, truthful connection and stale generation rejection");
}
