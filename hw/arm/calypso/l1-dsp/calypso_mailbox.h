/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/*
 * calypso_mailbox.h - data-memory access hook of the c54x core.
 *
 * Compiled in only with -DCALYPSO_MBX (c54x_exe tools/layer1_tester.c, which provides
 * calypso_mbx_actif and calypso_mbx_evt); otherwise the hook is empty.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef CALYPSO_MAILBOX_H
#define CALYPSO_MAILBOX_H

#include <stdint.h>

typedef enum {
    MBX_ARM_WR = 0,
    MBX_ARM_RD,
    MBX_DSP_WR,
    MBX_DSP_RD,
} CalypsoMbxSens;

extern int calypso_mbx_actif;

/* `avant` is the previous value (writes only), `ctx` the DSP PC. */
void calypso_mbx_evt(CalypsoMbxSens sens, uint16_t mot, uint16_t val,
                     uint16_t avant, uint32_t ctx, uint32_t fn, uint32_t insn);

#ifdef CALYPSO_MBX
static inline void calypso_mbx(CalypsoMbxSens sens, uint16_t mot, uint16_t val,
                               uint16_t avant, uint32_t ctx, uint32_t fn,
                               uint32_t insn)
{
    if (calypso_mbx_actif) {
        calypso_mbx_evt(sens, mot, val, avant, ctx, fn, insn);
    }
}
#else
#define calypso_mbx(sens, mot, val, avant, ctx, fn, insn) ((void)0)
#endif

#endif
