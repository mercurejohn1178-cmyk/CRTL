#include "bofdefs.h"
#include "beacon.h"
#include "beacon_gate.h"
#include "sleepmask.h"
#include "common_logger.h"

/* Define prototypes to resolve include file ordering issues */
void mask_text_section(PBEACON_INFO beacon_info);
void unmask_text_section(PBEACON_INFO beacon_info);

/* Include the source code for sleep mask capabilities */
#include "common_mask.c"
#include "memory_cleanup.c"

/* EVASIVE_SLEEP information:
 *   Not supported on x86.
 */
#if _WIN64
#define EVASIVE_SLEEP 0
#endif

/* Pick which implementation to use by choosing only one */
#if EVASIVE_SLEEP
#include "evasive_sleep.c"
//#include "evasive_sleep_stack_spoof.c"
#endif

#include "beacon_gate.c"

/* USE_SYSCALLS information:
 *   Determine which system call method should be included.
 */
#if USE_SYSCALLS
	#ifdef SYSCALLS_embedded
	#include "syscalls_embedded.c"
	#endif

	#ifdef SYSCALLS_indirect
	#include "syscalls_indirect.c"
	#endif

	#ifdef SYSCALLS_indirect_randomized
	#include "syscalls_indirect_randomized.c"
	#endif

	#ifdef SYSCALLS_beacon
	#include "syscalls_beacon.c"
	#endif
#endif
#include "mask_text_section.c"

#if IMPL_CHKSTK_MS || EVASIVE_SLEEP
void ___chkstk_ms() { /* needed to resolve linker errors for bof_extract */ }
#endif

/* do not change the sleep_mask function parameters */
void sleep_mask(PBEACON_INFO info, PFUNCTION_CALL functionCall) {
	DLOGT("**** sleep_mask function start  ****\n");

	/* Perform one-time setup for masking text section with system calls */
	setup_text_section(info);

	/* call into beacon gate */
	beacon_gate_wrapper(info, functionCall);

	DLOGT("**** sleep_mask function end  ****\n");
}
