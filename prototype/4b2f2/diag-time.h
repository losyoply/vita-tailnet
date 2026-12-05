#ifndef VT_DIAG_TIME_H
#define VT_DIAG_TIME_H
#include <stdint.h>
/* Unsigned monotonic millisecond differences remain valid across wrap,
 * for bounded intervals below 2^31 ms. */
#define DATA_BUDGET_MS 110000u
#define STEP_BUDGET_MS 35000u
#define INNER_BUDGET_MS 25000u
#define PROVISION_BUDGET_MS 600000u
static inline int elapsed(uint32_t start,uint32_t now,uint32_t limit){return (uint32_t)(now-start)>=limit;}
#endif
