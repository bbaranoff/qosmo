/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore); C54x
 * emulation with the support of TI's C54x documentation (SPRU131, SPRU172) and Calypso DSP ROM.
 * Not affiliated with or endorsed by Osmocom or TI.
 */
/*
 * c54x_irq.c - interrupts: IFR/IMR, frame IT, level hold.
 *
 * Split out of calypso_c54x.c on 2026-09-18 (one file per role).
 * File map in c54x_internal.h.
 */
#include "c54x_internal.h"
#include "hw/arm/calypso/calypso_debug.h"

bool c54x_irq_level_check(C54xState *s)
{
    /* Level hold: keep bit 12 pending in the IFR until the frame IT has been vectored (vec 28), so
     * the next INTM=0 window picks it up. */
    /* INT10n (bit 14) is a LEVEL line: the DMA line. */
    if (calypso_rhea_dma_irq_level()) {
        s->ifr |= (1u << C54X_IT_DMA_BIT);
    }

    if ((s->st1 & ST1_INTM) || s->delay_slots != 0) return false;
    /* Do not vector until the ROM has relocated IPTR: reset value 0x1ff puts the vector table at
     * 0xff80, which is garbage. */
    if (((s->pmst >> PMST_IPTR_SHIFT) & 0x1FF) == 0x1FF) return false;
    uint16_t pend = (uint16_t)(s->ifr & s->imr);
    if (!pend) return false;
    int b = __builtin_ctz(pend);          /* lowest set bit = highest priority */
    /* Priority: the frame IT (bit 12 / vec 28) outranks lower bits such as BRINT0 (bit 5), which
     * would steal the rare window and re-mask INTM. */
    int vec = b + 16;                     /* C54x: maskable IMR bit b -> vector b+16 */
    /* Bit 3 is the DSP timer: the frame IT is raised on bit 12 / vector 28 at the source, so vec =
     * b + 16 holds with no exception. */
    c54x_ifr_clear(s, (uint16_t)(1u << b), "vector-level");
    s->sp--; data_write(s, s->sp, (uint16_t)s->pc);
    /* Push XPC ONLY in extended mode (xpc != 0), as a standard c54x does. */
    if (s->xpc != 0) { s->sp--; data_write(s, s->sp, s->xpc); }
    s->st1 |= ST1_INTM;
    s->xpc = 0;
    uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
    s->pc = (uint16_t)((iptr * 0x80) + vec * 4);
    return true;
}

