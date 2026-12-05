#ifndef VT_RESUME_POLICY_H
#define VT_RESUME_POLICY_H
#include <stdint.h>
/* Hardware delivered RESUME, not DEACTIVATE, on LiveArea return.
 * A power wake can also deliver RESUME. Restore the display only; never
 * exit the process, infer departure, or alter network state. */
enum { VT_EVT_ACTIVATE=0x10000001u, VT_EVT_DEACTIVATE=0x10000002u, VT_EVT_RESUME=0x10000003u };
static inline int vt_ui_should_rebind(unsigned presented,int receive_rc,uint32_t event){
 return presented&&receive_rc==0&&event==VT_EVT_RESUME;
}
#endif
