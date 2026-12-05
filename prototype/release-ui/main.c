#include <psp2/ctrl.h>
#include <psp2/touch.h>
#include <psp2/kernel/processmgr.h>
#include <psp2/kernel/threadmgr.h>
#include "cpu-screen.h"
#include <stdio.h>
#include "model.h"
#include "dirty-plan.h"
#ifdef VT_SERVICE_CLI
#include "cli-dirty.h"
static CliVisual cli_drawn;
#endif
#ifdef VT_STANDALONE_UI
#include "layout-dirs.h"
#include <psp2/appmgr.h>
static unsigned standalone_handoff;
static int standalone_launcher(void){
 SceIoStat st={0};
 if(sceIoGetstat("ux0:app/VTBG00003/eboot.bin",&st)<0||!SCE_S_ISREG(st.st_mode))return 0;
 int rc=sceAppMgrLaunchAppByUri(0xFFFFF,"psgm:play?titleid=VTBG00003");
 screen_log("standalone_launch_helper",rc);if(rc>=0)standalone_handoff=1;return rc>=0;
}
#endif

/* Independent layout preview. No plugin imports, no system writes, no
 * identity credentials, no sockets. The live service adapter is a later
 * release gate. Use firmware's font (not a redistributed font file). */
static const unsigned bg=RGB(16,20,25),panel=RGB(27,33,40),line=RGB(53,62,72),ink=RGB(243,245,247),muted=RGB(165,177,189),green=RGB(89,204,154),amber=RGB(246,197,116);
#ifdef VT_LIVE_UI
static UiModel m;
#else
static UiModel m={.preview=1,.count=6};
#endif
static int message=0;
#ifdef VT_LIVE_UI
#include "live-client.h"
#endif
#ifdef VT_RELEASE_PARENT
#include "release-parent.h"
#endif
static void txt(int x,int y,float scale,unsigned c,const char *s){screen_text(x,y,scale,c,s,1);}
static void rect(int x,int y,int w,int h,unsigned c){cpu_rect(screen_pixels,x,y,w,h,c);}
static void roundbox(int x,int y,int w,int h,int r,unsigned c){(void)r;rect(x,y,w,h,c);}
static void dot(int x,int y,int r,unsigned c){rect(x-r,y-r,r*2,r*2,c);}
static void center(int x,int y,int w,float scale,unsigned c,const char *s){txt(x+(w-screen_text(0,0,scale,c,s,0))/2,y,scale,c,s);}
static void outline(int x,int y,int w,int h){rect(x,y,w,2,green);rect(x,y+h-2,w,2,green);rect(x,y,2,h,green);rect(x+w-2,y,2,h,green);}
#ifdef VT_RELEASE_PARENT
static int render_login(void){screen_begin(bg);unsigned phase=rc_login_status.phase;
 if(rc_login_command.action==VLC_SIGNOUT){txt(36,48,1.15f,ink,"登出本機帳號");rect(32,81,896,1,line);int terminal=phase==VL_SIGNED_OUT||phase==VL_REBOOT_REQUIRED||phase==VL_FAILED||phase==VL_UNCERTAIN;const char *label=phase==VL_SIGNED_OUT?"本機登出完成":phase==VL_REBOOT_REQUIRED?"請重新開機後再登出":phase==VL_FAILED?"登出未完成・請確認 Wi-Fi":phase==VL_UNCERTAIN?"狀態未確認・請重新開機":"正在移除本機登入資料";center(32,234,896,1.02f,phase==VL_SIGNED_OUT?green:ink,label);center(32,283,896,.78f,muted,"不會移除 Tailscale 管理台中的裝置");roundbox(60,464,840,54,6,panel);center(60,496,840,.89f,ink,terminal?"返回（×）":"正在處理");return screen_present();}
 txt(36,48,1.15f,ink,"登入 Tailscale");rect(32,81,896,1,line);
 if(phase==VL_QR){unsigned side=rc_login_status.side,scale=352/(side+8),span=(side+8)*scale;int x=44+(352-(int)span)/2,y=99+(352-(int)span)/2;rect(x,y,span,span,RGB(255,255,255));for(unsigned j=0;j<side;j++)for(unsigned i=0;i<side;i++)if(vl_pixel(&rc_login_status,i,j))rect(x+(i+4)*scale,y+(j+4)*scale,scale,scale,RGB(0,0,0));txt(422,133,.94f,ink,"請用手機掃描 QR Code 登入");txt(422,174,.78f,muted,"或在瀏覽器開啟以下網址：");const char *u=rc_login_status.url;for(unsigned i=0;*u&&i<4;i++){char part[49]={0};size_t n=strlen(u);if(n>48)n=48;memcpy(part,u,n);txt(422,206+(int)i*27,.70f,ink,part);u+=n;}txt(422,368,.75f,amber,"完成驗證後會自動更新畫面");}
 else {const char *label=phase==VL_AUTHORIZED?"登入成功":phase==VL_FAILED?"登入失敗，請返回重試":phase==VL_CANCELLED?"已取消登入":phase==VL_CANCELLING?"正在取消登入":phase==VL_UNCERTAIN?"服務狀態未確認，請勿重複啟動":rc_login_promoting?"正在啟動服務":"正在連接 Tailscale";center(32,234,896,1.12f,phase==VL_AUTHORIZED?green:ink,label);if(phase==VL_AUTHORIZED)center(32,285,896,.88f,muted,"尚未啟動 VPN，可手動取得裝置清單");}
 if(phase==VL_AUTHORIZED){roundbox(510,464,390,54,6,green);center(510,496,390,.89f,bg,"啟動服務（○）");roundbox(60,464,390,54,6,panel);center(60,496,390,.89f,ink,"返回（×）");}
 else {roundbox(60,464,840,54,6,panel);center(60,496,840,.89f,ink,phase==VL_FAILED||phase==VL_CANCELLED||phase==VL_UNCERTAIN?"返回（×）":phase==VL_CANCELLING||rc_login_promoting?"正在等待結束":"取消登入（×）");}
 return screen_present();}
static void login_back(void){unsigned p=rc_login_status.phase;if(rc_login_command.action==VLC_SIGNOUT){if(p==VL_SIGNED_OUT||p==VL_REBOOT_REQUIRED||p==VL_FAILED||p==VL_UNCERTAIN){if(p==VL_SIGNED_OUT)live_reset_account();rc_login_close();message=p==VL_SIGNED_OUT?16:p==VL_REBOOT_REQUIRED?15:17;}return;}if(p==VL_AUTHORIZED||p==VL_FAILED||p==VL_CANCELLED||p==VL_UNCERTAIN){rc_login_close();return;}if(p!=VL_CANCELLING)(void)rc_login_action(VLC_CANCEL);}
static void login_confirm(void){if(rc_login_status.phase==VL_AUTHORIZED)(void)rc_login_action(VLC_PROMOTE);}
#endif
static void init_model(void){
#ifdef VT_LIVE_UI
 live_init();
#else
 const char *names[]={"示範電腦 01","示範電腦 02","示範掌機 03","示範手機 04","示範電腦 05","示範電腦 06"};for(unsigned i=0;i<m.count;i++){snprintf(m.peers[i].name,sizeof m.peers[i].name,"%s",names[i]);m.peers[i].key[0]=i+1;m.peers[i].selected=i<2;}
#endif
}
static void page(unsigned p){m.page=p;m.focus=m.scroll=0;message=0;}
static void move(int delta){
#ifdef VT_RELEASE_PARENT
 if(m.page==UI_SETTINGS){int n=(int)m.focus+delta;
#ifdef VT_SERVICE_CLI
 unsigned f=(unsigned)(n<0?0:n>4?4:n);if(rc_manual_began)return;
#else
 unsigned f=(unsigned)(n<0?0:n>3?3:n);
#endif
 if(f!=m.focus){message=0;}m.focus=f;return;}
#endif
 if(m.page!=UI_DEVICES||!m.count)return;
 int n=(int)m.focus+delta;if(n<0)n=0;if(n>=(int)m.count)n=(int)m.count-1;m.focus=(unsigned)n;if(m.focus<m.scroll)m.scroll=m.focus;if(m.focus>=m.scroll+5)m.scroll=m.focus-4;}
static void activate(void){
#ifdef VT_STANDALONE_UI
 if(m.page==UI_SETTINGS||(!client.verified&&m.page==UI_OVERVIEW)){if(pending_op&&pending_op!=CT_PROBE){message=4;return;}message=standalone_launcher()?0:9;return;}
#endif
#ifdef VT_RELEASE_PARENT
#ifdef VT_SERVICE_CLI
 if(rc_manual_began)return;
 if(m.focus==4){int rc=sceAppMgrLaunchAppByUri(0xFFFFF,"psgm:play?titleid=VTUI00003");screen_log("cli_return_ui",rc);if(rc>=0){screen_close();sceKernelExitProcess(0);}message=20;return;}
#endif
 if(m.page==UI_SETTINGS){if(m.focus==3){if(message!=14){message=14;return;}int rc=rc_signout_start();message=rc==3?15:rc?0:17;return;}if(m.focus==1){if(message!=10){message=10;return;}if(client.verified&&m.requested){message=12;return;}int rc=vt_install_core();message=rc==0||rc==1?11:12;return;}if(m.focus==0){int rc=rc_open_helper(0);message=rc==2?13:rc?0:9;return;}int rc=rc_service_start();message=rc==2?13:rc?8:9;return;}
 if(!client.verified){if(m.page!=UI_OVERVIEW){message=3;return;}int rc=rc_service_start();message=rc==2?13:rc?8:9;return;}
#endif
#ifdef VT_LIVE_UI
 live_activate();
#else
 if(m.page==UI_DEVICES){message=ui_select(&m,m.focus)?0:2;}else message=1;
#endif
}
static const char *peer_text(const UiPeer *p){
#ifdef VT_LIVE_UI
 return ui_peer_status_text(&m,p,client.verified);
#else
 return ui_peer_status_text(&m,p,1);
#endif
}
static void message_area(void){rect(0,438,736,46,bg);if(message){const char *msg=message==14?"再按一次確認登出並清除選擇":message==15?"請中斷 VPN，重開機後再登出":message==16?"本機登出完成，可登入其他帳號":message==17?"登出未確認，請檢查狀態":message==10?"再按一次確認安裝核心插件":message==11?"插件已安裝，請重開機":message==12?"安裝未確認，請勿重開機":message==13?"背景服務已啟動":message==2?"最多只能選擇五台裝置":message==3?"服務尚未連接":message==4?"正在處理指令":message==5?"操作未確認，請稍後重試":message==6?"請先選擇裝置":message==7?"登入功能尚未整合":message==8?"正在取得裝置清單":message==9?"操作未完成・請確認插件及登入":"預覽版尚未接入正式服務";roundbox(240,445,480,34,7,panel);center(240,468,480,.72f,message==13||message==16?green:amber,msg);}else if(m.page==UI_DEVICES)txt(36,463,.68f,muted,"方向鍵選擇・○ 勾選・觸控亦可操作");}
#ifdef VT_RELEASE_PARENT
static void settings_border(unsigned i,unsigned c){int y=101+(int)i*85;rect(32,y,896,2,c);rect(32,y+74,896,2,c);rect(32,y,2,76,c);rect(926,y,2,76,c);}
#endif
#ifndef VT_SERVICE_CLI
static void header(void){
#ifdef VT_STANDALONE_UI
 txt(36,48,1.15f,ink,"Vita Tailnet");txt(744,44,.82f,amber,"獨立介面測試");txt(744,66,.63f,muted,"v0.1.0-probe");
#else
 txt(36,48,1.15f,ink,"Vita Tailnet");txt(744,44,.82f,amber,m.preview?"介面預覽":"整合測試版");txt(744,66,.63f,muted,"v0.1.0-alpha");
#endif
 rect(32,81,896,1,line);}
#endif
static unsigned prerequisites(void){
#ifdef VT_RELEASE_PARENT
 return (rc_core_installed()?1u:0u)|((rc_present(VT_IDENTITY)
#ifdef VT_LAYOUT_V2
 ||vt_identity_file("ux0:data/vt-login-identity-v1.bin")
#endif
 )?2u:0u);
#else
 return 3;
#endif
}
static void overview_card(unsigned prereq){char b[96];
  (void)prereq;
  roundbox(32,96,896,122,12,panel);dot(56,136,6,m.status==UI_ON?green:muted);
#ifdef VT_LIVE_UI
#ifdef VT_RELEASE_PARENT
  const char *overview=!(prereq&1)?"請先安裝核心插件":!(prereq&2)?"請先登入 Tailscale":live_unresponsive?"背景服務未連接":ui_overview_text(&m,client.verified,pending_op);
  txt(76,146,1.12f,live_unresponsive?amber:ink,overview);
#else
  txt(76,146,1.12f,live_unresponsive?amber:ink,live_unresponsive?"背景服務無回應":ui_overview_text(&m,client.verified,pending_op));
#endif
#else
  txt(76,146,1.12f,ink,ui_status_text(m.status));
#endif
  if(m.ip)snprintf(b,sizeof b,"Tailnet IP：%u.%u.%u.%u",m.ip>>24,(m.ip>>16)&255,(m.ip>>8)&255,m.ip&255);else snprintf(b,sizeof b,"Tailnet IP：—");txt(54,184,.79f,muted,b);roundbox(738,125,164,48,24,m.requested?green:line);
#if defined(VT_RELEASE_PARENT)||defined(VT_STANDALONE_UI)
  center(738,155,164,.78f,ink,!client.verified?"啟動服務":m.requested?"中斷":"連線");
#else
  center(738,155,164,.86f,ink,m.requested?"中斷":"連線");
#endif
  outline(737,124,166,50);}
static void overview_count(void){char b[96];rect(0,232,960,32,bg);snprintf(b,sizeof b,"已選裝置  %u / %u",ui_selected(&m),UI_MAX_SELECTED);txt(36,254,.85f,ink,b);txt(720,254,.74f,muted,"前往裝置頁編輯");}
/* Five rows end above the dedicated message strip (y=438). */
static void overview_rows(unsigned rows,int all){if(all)rect(0,264,960,174,bg);unsigned j=0;for(unsigned i=0;i<m.count&&j<5;i++)if(m.peers[i].selected){if(all||(rows&(1u<<j))){int y=266+(int)j*34;roundbox(32,y,896,31,7,panel);dot(57,y+15,4,muted);txt(77,y+22,.79f,ink,m.peers[i].name);txt(752,y+22,.72f,muted,peer_text(&m.peers[i]));}j++;}if(all&&!j)txt(54,304,.85f,muted,"尚未選擇裝置");}
static void device_count(void){char b[96];rect(0,83,960,54,bg);
  snprintf(b,sizeof b,"裝置選擇　%u / %u",ui_selected(&m),UI_MAX_SELECTED);txt(36,121,.95f,ink,b);
#ifdef VT_LIVE_UI
  txt(620,121,.73f,client.verified?muted:amber,client.verified?"已驗證裝置清單":"上次清單・服務未連接");
#else
  txt(620,121,.73f,muted,"示範清單・尚未登入");
#endif
}
static void device_rows(unsigned rows,int all){if(all)rect(0,138,960,300,bg);
#ifdef VT_LIVE_UI
 if(all&&!m.count)txt(52,185,.85f,muted,client.verified?"目前沒有裝置":"等待背景服務取得裝置");
#endif
 for(unsigned j=0;j<5&&m.scroll+j<m.count;j++)if(all||(rows&(1u<<j))){unsigned i=m.scroll+j;int y=138+(int)j*59;roundbox(32,y,896,53,9,panel);if(i==m.focus)outline(32,y,896,53);txt(52,y+34,.91f,ink,m.peers[i].name);txt(667,y+34,.72f,muted,peer_text(&m.peers[i]));roundbox(873,y+15,24,24,5,m.peers[i].selected?green:line);if(m.peers[i].selected)rect(879,y+21,12,12,bg);}}
static void device_border(unsigned focus,unsigned c){if(focus<m.scroll||focus>=m.count||focus-m.scroll>=5)return;int y=138+(int)(focus-m.scroll)*59;rect(32,y,896,2,c);rect(32,y+51,896,2,c);rect(32,y,2,53,c);rect(926,y,2,53,c);}
static void device_buttons(void){roundbox(746,441,82,34,7,panel);roundbox(838,441,90,34,7,panel);center(746,463,82,.7f,ink,"向上");center(838,463,90,.7f,ink,"向下");}
static void settings_content(void){
#ifdef VT_STANDALONE_UI
 roundbox(32,101,896,76,10,panel);txt(52,130,.94f,ink,"開啟服務管理器");txt(52,158,.73f,muted,"登入、插件安裝、背景服務啟動（沿用原本 App）");
 txt(52,220,.82f,muted,"本 App 為獨立管理介面，不直接啟動背景程序。");
 txt(52,260,.82f,muted,"背景服務啟動後，關閉管理器並重新開啟此介面。");
#else
#ifdef VT_RELEASE_PARENT
 const char *labels[]={"登入 Tailscale","安裝核心插件","啟動背景服務","登出本機帳號"};const char *details[]={"QR Code 或登入網址","首次安裝・需確認","取得清單，不自動連線","清除登入及裝置選擇・需確認"};
#else
  const char *labels[]={"登入 Tailscale","背景運行","休眠後自動重連","安裝與版本"};const char *details[]={"QR Code 與登入網址（尚未接入）","關閉管理介面後保持 VPN","安靜地重新連線","單一 VPK・引導安裝插件（尚未接入）"};
#endif
  for(unsigned i=0;i<4;i++){int y=101+(int)i*85;roundbox(32,y,896,76,10,panel);txt(52,y+29,.94f,ink,labels[i]);txt(52,y+57,.73f,muted,details[i]);
#ifdef VT_RELEASE_PARENT
  if(i==m.focus)outline(32,y,896,76);
#endif
  }
#endif
 }
static void nav_tab(unsigned i){const char *tabs[]={"總覽","裝置","設定"};int x=(int)i*320;rect(x,484,320,60,RGB(24,29,35));if(i==m.page)rect(x+93,484,134,3,green);center(x,520,320,.91f,i==m.page?green:muted,tabs[i]);}
static void content(unsigned prereq){rect(0,82,960,402,bg);if(m.page==UI_OVERVIEW){overview_card(prereq);overview_count();overview_rows(0,1);}else if(m.page==UI_DEVICES){device_count();device_rows(0,1);device_buttons();}else settings_content();message_area();}
static int render(unsigned prereq){
#ifdef VT_SERVICE_CLI
 static const char *menu[]={"登入 Tailscale","安裝核心插件","啟動背景服務","登出本機帳號","返回 Vita Tailnet"};
 const unsigned cli_bg=RGB(8,12,10);
 CliVisual next={1,m.focus,prereq,client.verified,message};unsigned dirty=cli_dirty(cli_drawn,next);int full=!!(dirty&CLI_ALL);
 if(!dirty)return 1;
 if(full){screen_begin(cli_bg);txt(28,42,1.08f,green,"Vita Tailnet / 服務終端");txt(28,518,.82f,muted,"↑ / ↓ 選擇   ○ 執行   SELECT 關閉");}
 else {UI_PROGRESS(UP_VBLANK);if(sceDisplayWaitVblankStart()<0)return 0;}
 UI_PROGRESS(UP_DRAW);
 if(full||(dirty&CLI_CORE)){if(!full)rect(0,57,960,30,cli_bg);txt(28,80,.86f,ink,(prereq&1)?"[ OK ] 核心插件已安裝":"[ -- ] 尚未安裝核心插件");}
 if(full||(dirty&CLI_ID)){if(!full)rect(0,87,960,30,cli_bg);txt(28,110,.86f,ink,(prereq&2)?"[ OK ] 已儲存登入資料":"[ -- ] 尚未登入");}
 if(full||(dirty&CLI_SERVICE)){if(!full)rect(0,117,960,34,cli_bg);txt(28,140,.86f,client.verified?green:muted,client.verified?"[ OK ] 背景服務已連接":"[ -- ] 尚未確認背景服務");}
 for(unsigned i=0;i<5;i++)if(full||(dirty&(1u<<i))){if(!full)rect(0,174+42*(int)i,960,42,cli_bg);char b[100];snprintf(b,sizeof b,"%s %u. %s",m.focus==i?">":" ",i+1,menu[i]);txt(28,205+42*(int)i,1.0f,m.focus==i?green:ink,b);}
 const char *s=message==18?"[ERR] 重新啟動背景服務失敗":message==19?"[ ... ] 正在重新啟動背景服務":message==20?"[ERR] 無法開啟主介面":message==8?"[ ... ] 正在確認背景服務":message==9?"[ERR] 啟動失敗，請確認插件及登入":message==13?"[ OK ] 服務已就緒，可返回主介面":message==10?"[ ? ] 再按一次確認安裝插件":message==11?"[ OK ] 插件已安裝，首次安裝需重開機":message==12?"[ERR] 安裝未確認":message==14?"[ ? ] 再按一次確認登出":message==15?"[ERR] 請先停止背景服務":message==16?"[ OK ] 已登出":message==17?"[ERR] 登出未確認":message==5?"[ERR] 服務指令未確認":"[READY] 選擇指令";
 if(full||(dirty&CLI_MESSAGE)){if(!full)rect(0,432,960,49,cli_bg);txt(28,462,.9f,message==13||message==16?green:amber,s);}
 int ok=full?screen_present():screen_dirty_present();if(ok){cli_drawn=next;screen_log(full?"cli_full":"cli_dirty_mask",dirty);}return ok;
#else
 screen_begin(bg);header();content(prereq);for(unsigned i=0;i<3;i++)nav_tab(i);return screen_present();
#endif
}
static int render_dirty(const UiModel *old_model,UiDirty d,unsigned prereq){
#ifdef VT_SERVICE_CLI
 if(1)return render(prereq);
#endif
 if(!d.flags&&!d.rows)return 1;
 if(screen_count!=1||(d.flags&UD_HEADER))return render(prereq);
 UI_PROGRESS(UP_VBLANK);if(sceDisplayWaitVblankStart()<0)return 0;
 UI_PROGRESS(UP_DRAW);if(d.flags&UD_CONTENT){content(prereq);if(d.flags&UD_NAV){nav_tab(old_model->page);nav_tab(m.page);}return screen_dirty_present();}
 if(m.page==UI_OVERVIEW){if(d.flags&UD_OVERVIEW)overview_card(prereq);if(d.flags&UD_COUNT)overview_count();if((d.flags&UD_LIST)||d.rows)overview_rows(d.rows,!!(d.flags&UD_LIST));}
 else if(m.page==UI_DEVICES){if(d.flags&UD_COUNT)device_count();if((d.flags&UD_LIST)||d.rows)device_rows(d.rows,!!(d.flags&UD_LIST));if((d.flags&UD_FOCUS)&&!(d.flags&UD_LIST)){device_border(old_model->focus,panel);device_border(m.focus,green);}}
#ifdef VT_RELEASE_PARENT
 else if(d.flags&UD_FOCUS){settings_border(old_model->focus,panel);settings_border(m.focus,green);}
#endif
 if(d.flags&UD_MESSAGE)message_area();
 return screen_dirty_present();
}
static void touch(int x,int y){
#ifdef VT_RELEASE_PARENT
 if(rc_login_modal){if(y>=464&&y<=518){if(rc_login_status.phase==VL_AUTHORIZED&&x>=510)login_confirm();else login_back();}return;}
#endif
#ifdef VT_SERVICE_CLI
 if(y>=174&&y<384&&!rc_manual_began){unsigned i=(unsigned)(y-174)/42;if(i<5){if(m.focus!=i)message=0;m.focus=i;activate();}}return;
#endif
 if(y>=484){page((unsigned)x/320);return;}if(m.page==UI_OVERVIEW){if(x>=738&&y>=125&&y<=173)activate();else if(y>=235&&y<=475)page(UI_DEVICES);}else if(m.page==UI_DEVICES){if(y>=441&&y<=475&&x>=746){if(x<=828)move(-1);else if(x>=838)move(1);}else if(y>=138&&y<433){unsigned j=(unsigned)(y-138)/59;if(j<5&&m.scroll+j<m.count){m.focus=m.scroll+j;activate();}}}else if(m.page==UI_SETTINGS){
#ifdef VT_STANDALONE_UI
 if(y>=101&&y<177)activate();
#elif defined(VT_RELEASE_PARENT)
 if(y>=101&&y<432){unsigned i=(unsigned)(y-101)/85;if(i<4){if(m.focus!=i)message=0;m.focus=i;activate();}}
#else
 if(y>=101&&y<=177)activate();
#endif
 }}
int main(void){
#ifdef VT_LAYOUT_V2
 if(!vt_layout_dirs())return 1;
#endif
#ifdef VT_STANDALONE_UI
 if(!vt_ensure_dir(VT_FILE("probe")))return 1;
#endif
 init_model();
#ifdef VT_SERVICE_CLI
 m.page=UI_SETTINGS;m.focus=2;
#endif
 if(!screen_init()){screen_close();return 1;}sceTouchSetSamplingState(SCE_TOUCH_PORT_FRONT,SCE_TOUCH_SAMPLING_STATE_START);
#ifdef VT_GXM_HANDOFF_PROBE
 gxm_handoff_probe();
#endif
#ifdef VT_RELEASE_PARENT
 ui_progress_start();
#endif
#ifdef VT_RELEASE_PARENT
 (void)rc_login_resume();unsigned login_drawn=~0u,login_was_visible=0;
#endif
 SceTouchPanelInfo pi={0};int mapped=sceTouchGetPanelInfo(SCE_TOUCH_PORT_FRONT,&pi)>=0&&pi.maxDispX>pi.minDispX&&pi.maxDispY>pi.minDispY;unsigned old=0,touched=0;
 UiModel drawn={0};int drawn_msg=-1;unsigned drawn_verified=2,drawn_pending=~0u,drawn_prereq=~0u,prereq=prerequisites();uint64_t prereq_at=0;for(;;){
#ifdef VT_UI_RESUME_REBIND
 if(ui_resume_poll())screen_resume_rebind();
#endif
#ifdef VT_SHARED_FB_UI
 if(shared_failed==2){screen_log("shared_owner_uncertain_exit",1);break;}
#endif
 UI_PROGRESS(UP_PAD);SceCtrlData d={0};if(sceCtrlPeekBufferPositive(0,&d,1)>0){unsigned e=d.buttons&~old;old=d.buttons;if(e&SCE_CTRL_SELECT)break;
#ifdef VT_RELEASE_PARENT
 if(rc_login_modal){if(e&SCE_CTRL_CROSS)login_back();else if(e&SCE_CTRL_CIRCLE)login_confirm();}else
#endif
 {
#ifndef VT_SERVICE_CLI
 if(e&(SCE_CTRL_LEFT|SCE_CTRL_LTRIGGER)){page((m.page+2)%3);}if(e&(SCE_CTRL_RIGHT|SCE_CTRL_RTRIGGER)){page((m.page+1)%3);}
#endif
 if(e&SCE_CTRL_UP){move(-1);}if(e&SCE_CTRL_DOWN){move(1);}if(e&SCE_CTRL_CIRCLE){activate();}
#ifndef VT_SERVICE_CLI
 if(e&SCE_CTRL_CROSS)page(UI_OVERVIEW);
#endif
 }}
 UI_PROGRESS(UP_TOUCH);SceTouchData t={0};if(sceTouchPeek(SCE_TOUCH_PORT_FRONT,&t,1)>0){if(t.reportNum&&!touched){int x=t.report[0].x,y=t.report[0].y;if(mapped){x=(x-pi.minDispX)*960/(pi.maxDispX-pi.minDispX);y=(y-pi.minDispY)*544/(pi.maxDispY-pi.minDispY);}else{x/=2;y/=2;}if(x>=0&&x<960&&y>=0&&y<544)touch(x,y);}touched=t.reportNum!=0;}
#ifdef VT_STANDALONE_UI
 /* Explicit helper launch only: stop this controller before another
  * process takes over the shared single-client command mailbox. */
 if(standalone_handoff)break;
#endif
#ifdef VT_LIVE_UI
 UI_PROGRESS(UP_LIVE);unsigned sf=m.focus;int sm=message;
#ifdef VT_RELEASE_PARENT
 if(!(rc_login_modal&&rc_login_command.action==VLC_SIGNOUT))live_poll();
#else
 live_poll();
#endif
 if(m.page==UI_SETTINGS){m.focus=sf;if(sm>=10)message=sm;}unsigned verified=client.verified,pending=pending_op|(live_unresponsive?0x100u:0);
#else
 unsigned verified=1,pending=0;
#endif
#ifdef VT_RELEASE_PARENT
 UI_PROGRESS(UP_LOGIN);rc_login_poll();if(!rc_login_modal&&verified&&(message==8||message==9))message=13;if(!verified&&message==13)message=0;if(rc_login_modal){if(!login_was_visible||login_drawn!=rc_login_revision){UI_PROGRESS(UP_DRAW);if(render_login()){login_drawn=rc_login_revision;login_was_visible=1;}else sceKernelDelayThread(250000);}UI_PROGRESS(UP_DELAY);sceKernelDelayThread(20000);continue;}
#ifdef VT_SERVICE_CLI
 rc_manual_poll();if(message==8&&live_unresponsive&&!rc_manual_began
#ifdef VT_SIMPLE_OWNER
 &&!rc_startup_pending()
#endif
 )message=18;
#endif
 if(login_was_visible){drawn_msg=-1;login_was_visible=0;
#ifdef VT_SERVICE_CLI
 cli_drawn.valid=0;
#endif
 }
#endif
 /* Heartbeat revisions alone do not require a repaint. */
 UI_PROGRESS(UP_PREREQ);uint64_t now=sceKernelGetSystemTimeWide();if(now-prereq_at>=250000ull){prereq_at=now;prereq=prerequisites();}
 UI_PROGRESS(UP_DRAW);UiModel visual=m;visual.generation=0;if(drawn_msg!=message||drawn_verified!=verified||drawn_pending!=pending||drawn_prereq!=prereq||memcmp(&drawn,&visual,sizeof visual)){UiDirty d=ud_plan(&drawn,&visual,drawn_msg,message,drawn_verified,verified,drawn_pending,pending,drawn_prereq,prereq);if(render_dirty(&drawn,d,prereq)){drawn=visual;drawn_msg=message;drawn_verified=verified;drawn_pending=pending;drawn_prereq=prereq;}else{drawn_msg=-1;sceKernelDelayThread(250000);}}UI_PROGRESS(UP_DELAY);sceKernelDelayThread(20000);}
 screen_close();sceKernelExitProcess(0);return 0;}
