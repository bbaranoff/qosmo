/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */

#ifndef HW_INTC_CALYPSO_INTH_H
#define HW_INTC_CALYPSO_INTH_H

#include "hw/sysbus.h"
#include "qom/object.h"

#define TYPE_CALYPSO_INTH "calypso-inth"
OBJECT_DECLARE_SIMPLE_TYPE(CalypsoINTHState, CALYPSO_INTH)

#define CALYPSO_INTH_NUM_IRQS  32

struct CalypsoINTHState {

    SysBusDevice parent_obj;

    MemoryRegion iomem;

    qemu_irq parent_irq;
    qemu_irq parent_fiq;

    uint16_t ilr[CALYPSO_INTH_NUM_IRQS];

    uint16_t ith_v;
    uint16_t fiq_v;
    uint32_t levels;
    uint32_t mask;
    int rr_start;
    uint16_t last_num;          /* last IRQ number handed to the ARM (IRQ_NUM read) */
    uint64_t frame_eoi;         /* IRQ_CTRL end-of-service writes for the TPU frame IRQ */
};

uint64_t calypso_inth_frame_eoi(void);
void calypso_inth_etat(uint32_t *levels, uint32_t *mask, unsigned *svc, unsigned *last);
bool calypso_inth_irq_masked(int irq);
bool calypso_inth_irq_pending(int irq);   /* interrupt raised, not yet serviced */

#endif
