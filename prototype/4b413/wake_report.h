#ifndef VT_WAKE_REPORT_V2_H
#define VT_WAKE_REPORT_V2_H
#include <stdint.h>
#include <stddef.h>
/* Fixed-width user/kernel ABI. Pass one pointer and one size through the
 * syscall boundary, never additional arguments on the user stack. */
typedef struct {
 uint32_t word;
 int32_t state;
 uint32_t ip,gw,iface,flags;
} WakeReportV2;
_Static_assert(sizeof(WakeReportV2)==24&&offsetof(WakeReportV2,iface)==16&&offsetof(WakeReportV2,flags)==20,"wake report ABI");
#endif
