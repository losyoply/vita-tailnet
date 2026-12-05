#ifndef VT_COLD_START_POLICY_H
#define VT_COLD_START_POLICY_H
/* The accepted core and native attachment both refuse module_stop. The
 * only first child ticket is issued by the never-reset in-memory handoff
 * counter. A later ticket is NOT a fresh boot, even if LH_IDLE or UI_OFF.
 * Restrict automatic rotation to the supported core+child launch path,
 * and corroborate it with two complete interface-list observations. */
enum { COLD_REFUSE, COLD_NOTHING, COLD_ARCHIVE };
static inline unsigned cold_plan(int scan_ok,unsigned present,unsigned ticket,int owner,int clean_interfaces){
 if(!scan_ok||!owner||!ticket)return COLD_REFUSE;
 if(!present)return COLD_NOTHING;
 return ticket==1&&clean_interfaces?COLD_ARCHIVE:COLD_REFUSE;
}
#endif
