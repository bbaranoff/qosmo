/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/* calypso_debug.c - calypso_getenv(): getenv() memoised by name. */
#include "qemu/osdep.h"
#include "hw/arm/calypso/calypso_debug.h"

#include <stdlib.h>
#include <string.h>
#include <pthread.h>

#define GETENV_MEMO 512
static struct { const char *name; const char *val; } s_env[GETENV_MEMO];
static int s_env_n;
static pthread_mutex_t s_env_mu = PTHREAD_MUTEX_INITIALIZER;

const char *calypso_getenv(const char *name)
{
    if (!name) return NULL;
    /* fast path: string literals have one address per call site, and the same variable is usually
     * asked from the same site */
    int n = __atomic_load_n(&s_env_n, __ATOMIC_ACQUIRE);
    for (int i = 0; i < n; i++)
        if (s_env[i].name == name) return s_env[i].val;
    for (int i = 0; i < n; i++)
        if (!strcmp(s_env[i].name, name)) return s_env[i].val;
    const char *v = getenv(name);
    pthread_mutex_lock(&s_env_mu);
    if (s_env_n < GETENV_MEMO) {
        s_env[s_env_n].name = name;
        s_env[s_env_n].val  = v;
        __atomic_store_n(&s_env_n, s_env_n + 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&s_env_mu);
    return v;
}
