#include "model.h"
#include <assert.h>
#include <stdio.h>
int main(void){
 UiModel m={.status=UI_ON,.requested=1};UiPeer p={.selected=1};
 assert(!strcmp(ui_peer_status_text(&m,&p,1),"路徑未確認"));
 assert(!strcmp(ui_peer_status_text(&m,&p,0),"狀態待確認"));
 p.path=UI_PATH_DIRECT;assert(!strcmp(ui_peer_status_text(&m,&p,1),"P2P 直連"));
 p.path=UI_PATH_DERP;assert(!strcmp(ui_peer_status_text(&m,&p,1),"DERP 中繼"));
 assert(ui_path_age(UI_PATH_DIRECT,15000001,1)==UI_PATH_DIRECT);
 assert(ui_path_age(UI_PATH_DIRECT,15000002,1)==UI_PATH_LAST_DIRECT);
 assert(ui_path_age(UI_PATH_DERP,15000002,1)==UI_PATH_LAST_DERP);
 assert(ui_path_age(UI_PATH_LAST_DERP,60000000,1)==UI_PATH_LAST_DERP);
 assert(ui_path_age(UI_PATH_DERP,1,2)==UI_PATH_UNKNOWN);
 assert(ui_path_age(UI_PATH_DIRECT,20,0)==UI_PATH_UNKNOWN);
 p.path=UI_PATH_LAST_DIRECT;assert(!strcmp(ui_peer_status_text(&m,&p,1),"上次 P2P 直連"));
 p.path=UI_PATH_LAST_DERP;assert(!strcmp(ui_peer_status_text(&m,&p,1),"上次 DERP 中繼"));
 p.selected=0;assert(!strcmp(ui_peer_status_text(&m,&p,1),"未選擇"));
 p.selected=1;m.status=UI_RECONNECTING;assert(!strcmp(ui_peer_status_text(&m,&p,1),"正在重新連線"));
 assert(!strcmp(ui_overview_text(&m,0,1),"正在確認服務"));
 assert(!strcmp(ui_overview_text(&m,0,0),"服務狀態未確認"));
 m.status=UI_OFF;assert(!strcmp(ui_overview_text(&m,1,0),"未連線"));
 puts("PEER_STATUS_PASS");
}
