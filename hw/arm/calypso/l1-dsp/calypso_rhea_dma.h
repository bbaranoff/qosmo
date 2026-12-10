/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/*
 * calypso_rhea_dma.h - Calypso RHEA DMA controller, MCU side (FFFF:FC00).
 * Source: CAL207 11 (ti-calypso2.pdf).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef CALYPSO_RHEA_DMA_H
#define CALYPSO_RHEA_DMA_H

#include "exec/hwaddr.h"
#include <stdint.h>
#include <stdbool.h>

#define CALYPSO_RHEA_DMA_BASE 0xFFFFFC00

uint64_t calypso_rhea_dma_read(void *opaque, hwaddr off, unsigned size);
void     calypso_rhea_dma_write(void *opaque, hwaddr off, uint64_t val, unsigned size);

/* Same register bank seen from the DSP's Rhea bus (XIO:FC00..FCFF, CAL207 11.1). */
bool     calypso_rhea_dma_xio(bool write, uint16_t pa, uint16_t *val, uint16_t pc);

/* Receive request: the RIF signals that a burst is available and that the firmware picked DMA mode
 * (RDMA_MASK=0). */
struct C54xState;
void     calypso_rhea_dma_rx_request(struct C54xState *s);

/* Stream pump: hand the next full page pair of the receiver to the double buffer (continuous mode
 * only), once the DSP is idle. */
int      calypso_rhea_dma_pump(struct C54xState *s);
/* True while DMA2 is armed as a one-shot window (the SB task: ALGTH=764). */
bool     calypso_rhea_dma_one_shot(void);
/* True while DMA2 is armed for reception at all: the RIF drops samples arriving outside a receive
 * window (the radio is off between windows). */
bool     calypso_rhea_dma_rx_armed(void);

/* Level of the INT10n line. */
uint16_t calypso_rhea_dma_get_daram(void);
uint16_t calypso_rhea_dma_get_len_words(void);
bool     calypso_rhea_dma_irq_level(void);

#endif
