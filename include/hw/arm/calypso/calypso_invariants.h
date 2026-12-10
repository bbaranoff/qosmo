/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
#ifndef CALYPSO_INVARIANTS_H
#define CALYPSO_INVARIANTS_H
#include <stdbool.h>
/* Manifest: dump the active CALYPSO_* once. */
void calypso_manifest_once(void);
/* Invariant: if ok=false, [INVARIANT-FAIL] <tag> once. */
bool calypso_invariant(const char *tag, bool ok, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
#endif
