#ifndef VT41_KERNEL_SCOPE_H
#define VT41_KERNEL_SCOPE_H
#include "../4b30a/route-proof.h"
#include <errno.h>
/* Read-only kernel route evidence. Independent of launcher receipts.
 * Does NOT establish absence of an unaddressed interface: that needs a
 * native interface inventory and is still a separate precondition. */
typedef struct {MRProof proof;Detail loop;unsigned captured,latched;} KScope;
typedef int (*KSLoop)(void *,Detail *);
int ks_capture(KScope *,uint64_t,MRRead,KSLoop,void *);
int ks_preflight(KScope *,MRRead,KSLoop,void *);
int ks_live(KScope *,uint64_t,MRRead,KSLoop,void *,unsigned *);
int ks_restored(KScope *,MRRead,KSLoop,void *);
#endif
