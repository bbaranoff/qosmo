/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/*
 * calypso_debug.h - env-gated probe output infrastructure
 *
 * All diagnostic probes are SILENT by default. They are enabled through a
 * single env var:
 *
 *   CALYPSO_DEBUG="probe1,probe2,probe3,..."    - enables the listed probes
 *   CALYPSO_DEBUG=ALL                          - enables everything
 *   CALYPSO_DEBUG="ALL,..."                     - same
 *
 * The probe name is normalised to upper case, with '-' / ' ' / '.' / '/'
 * replaced by '_'. Matching is case-insensitive: probe "IMR-W" matches the
 * entry "imr-w" as well as "IMR_W".
 *
 * Cache: the list is parsed ONCE on the first call and stored.
 * Lookup = O(N) over the list (~50 ns for the typical 10-20 probes).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_CALYPSO_DEBUG_H
#define HW_ARM_CALYPSO_DEBUG_H

#include <stdbool.h>
#include <stdio.h>

extern int  calypso_debug_master;
void        calypso_debug_master_init(void);
bool        calypso_debug_enabled_(const char *probe_name);   /* real impl */

static inline bool calypso_debug_enabled(const char *probe_name)
{
    if (__builtin_expect(calypso_debug_master < 0, 0)) {
        calypso_debug_master_init();
    }
    if (__builtin_expect(calypso_debug_master == 0, 1)) {
        return false;
    }
    return calypso_debug_enabled_(probe_name);
}

#define CALYPSO_DBG(probe_name, fmt, ...) \
    do { \
        if (calypso_debug_enabled(probe_name)) { \
            fprintf(stderr, fmt, ##__VA_ARGS__); \
        } \
    } while (0)

#define C54_DBG(probe, fmt, ...) \
    CALYPSO_DBG(probe, "[c54x] " fmt "\n", ##__VA_ARGS__)
#define TRX_DBG(probe, fmt, ...) \
    CALYPSO_DBG(probe, "[calypso-trx] " fmt "\n", ##__VA_ARGS__)
#define BSP_DBG(probe, fmt, ...) \
    CALYPSO_DBG(probe, "[BSP] " fmt "\n", ##__VA_ARGS__)
#define IOTA_DBG(probe, fmt, ...) \
    CALYPSO_DBG(probe, "[iota] " fmt "\n", ##__VA_ARGS__)
#define PCB_DBG(probe, fmt, ...) \
    CALYPSO_DBG(probe, "[pcb] " fmt "\n", ##__VA_ARGS__)
#define INTH_DBG(probe, fmt, ...) \
    CALYPSO_DBG(probe, "[INTH] " fmt "\n", ##__VA_ARGS__)
#define UART_DBG(probe, fmt, ...) \
    CALYPSO_DBG(probe, fmt "\n", ##__VA_ARGS__)
#define TIMER_DBG(probe, fmt, ...) \
    CALYPSO_DBG(probe, "[timer] " fmt "\n", ##__VA_ARGS__)
#define TWL3025_DBG(probe, fmt, ...) \
    CALYPSO_DBG(probe, "[twl3025] " fmt "\n", ##__VA_ARGS__)

static inline const char *cdbg_env(const char *token)
{
    return calypso_debug_enabled(token) ? "1" : NULL;
}

#endif

/* calypso_gate() - ONE semantics for every environment-driven switch */
int calypso_gate(const char *nom, int defaut);

/* getenv() memoised by name. */
const char *calypso_getenv(const char *name);
