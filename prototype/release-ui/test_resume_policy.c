#include <assert.h>
#include "resume-policy.h"
int main(void){
 assert(!vt_ui_should_rebind(1,0,VT_EVT_DEACTIVATE));
 assert(!vt_ui_should_rebind(1,0,VT_EVT_ACTIVATE));
 assert(vt_ui_should_rebind(1,0,VT_EVT_RESUME));
 assert(!vt_ui_should_rebind(0,0,VT_EVT_RESUME));
 assert(!vt_ui_should_rebind(1,-1,VT_EVT_RESUME));
 assert(!vt_ui_should_rebind(1,0,0x10000004u));
 assert(!vt_ui_should_rebind(1,0,0));
 return 0;
}
