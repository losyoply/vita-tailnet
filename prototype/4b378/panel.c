#include <psp2/ctrl.h>
#include <stdint.h>
#include "debugScreen.h"
#include "buttons.h"
static unsigned enter,back;
int vt_panel_init(void){enter=vt_enter_button();back=vt_back_button(enter);return psvDebugScreenInit();}
unsigned vt_panel_buttons(void){
 SceCtrlData p={0};if(sceCtrlPeekBufferPositive(0,&p,1)<0)return 0;
 return (p.buttons&enter?1u:0u)|(p.buttons&back?2u:0u);
}
void vt_panel_draw(int state,const char *detail,int round,int verified){
 int x=0,y=0;psvDebugScreenSetCoordsXY(&x,&y);
 const char *status=state==0?"DISCONNECTED":state==1?"CONNECTING":state==2?"RELAY READY":state==3?"DISCONNECTING":"ERROR / STOPPED";
 psvDebugScreenPrintf("\x1b[0m\x1b[36mVITA TAILNET  |  V2b FOREGROUND PREVIEW\x1b[0m                                       \n");
 psvDebugScreenPrintf("--------------------------------------------------------------------------------\n\n");
 psvDebugScreenPrintf("   STATUS: %-25s    Session %d / 8                                      \n",status,round);
 psvDebugScreenPrintf("   %-88s\n\n",detail);
 psvDebugScreenPrintf("   Transport: DERP  |  One authorized peer  |  UDP 6001                          \n");
 psvDebugScreenPrintf("   Peer traffic: %-24s                                               \n\n",verified?"VERIFIED":"NOT VERIFIED");
 if(state==0||state==2||state==4)
  psvDebugScreenPrintf("   %s  %-72s\n",vt_button_name(state==0?enter:back),state==0?"Connect / Reconnect":state==2?"Disconnect safely":"Exit");
 else psvDebugScreenPrintf("   %-75s\n","Please keep this application open");
 psvDebugScreenPrintf("   Keep this app in foreground. No background or general VPN yet.                \n");
 psvDebugScreenPrintf("   Do not peel LiveArea or suspend while connected.                               \n");
}
