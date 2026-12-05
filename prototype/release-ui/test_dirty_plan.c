#include "dirty-plan.h"
#include <assert.h>
#include <stdio.h>
int main(void){UiModel a={.page=UI_DEVICES,.count=2},b=a;UiDirty d;
 d=ud_plan(&a,&b,-1,0,1,1,0,0,0,0);assert(d.flags==(UD_HEADER|UD_CONTENT|UD_NAV));
 b.page=UI_SETTINGS;d=ud_plan(&a,&b,0,0,1,1,0,0,0,0);assert(d.flags==(UD_CONTENT|UD_NAV));
 b=a;b.generation=5;d=ud_plan(&a,&b,0,0,1,1,0,0,0,0);assert(!d.flags&&!d.rows);
 b=a;b.focus=1;d=ud_plan(&a,&b,0,0,1,1,0,0,0,0);assert(d.flags==UD_FOCUS&&!d.rows);
 b=a;b.peers[1].selected=1;d=ud_plan(&a,&b,0,0,1,1,0,0,0,0);assert(d.flags==UD_COUNT&&d.rows==2);
 b=a;b.scroll=1;d=ud_plan(&a,&b,0,0,1,1,0,0,0,0);assert(d.flags==UD_LIST);
 a.page=b.page=UI_OVERVIEW;b=a;b.status=UI_ON;b.ip=0x64400001;d=ud_plan(&a,&b,0,0,1,1,0,0,0,0);assert(d.flags==UD_OVERVIEW);
 d=ud_plan(&a,&a,0,5,1,1,0,0,0,0);assert(d.flags==UD_MESSAGE);
 puts("DIRTY_PLAN_PASS 8 representative cases");return 0;}
