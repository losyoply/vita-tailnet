#ifndef VT_BUTTONS_H
#define VT_BUTTONS_H
#include <psp2/apputil.h>
#include <psp2/system_param.h>
#include <psp2/ctrl.h>
/* Read the system preference, not a region guess. Circle is the
 * fallback for the Japanese console if the query fails. */
static inline unsigned vt_enter_button(void){
 SceAppUtilInitParam init={0};SceAppUtilBootParam boot={0};
 int value=SCE_SYSTEM_PARAM_ENTER_BUTTON_CIRCLE;
 (void)sceAppUtilInit(&init,&boot);
 if(sceAppUtilSystemParamGetInt(SCE_SYSTEM_PARAM_ID_ENTER_BUTTON,&value)<0)
  value=SCE_SYSTEM_PARAM_ENTER_BUTTON_CIRCLE;
 return value==SCE_SYSTEM_PARAM_ENTER_BUTTON_CROSS?SCE_CTRL_CROSS:SCE_CTRL_CIRCLE;
}
static inline unsigned vt_back_button(unsigned enter){return enter==SCE_CTRL_CROSS?SCE_CTRL_CIRCLE:SCE_CTRL_CROSS;}
static inline const char *vt_button_name(unsigned b){return b==SCE_CTRL_CROSS?"X":"O";}
#endif
