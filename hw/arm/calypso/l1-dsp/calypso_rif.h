/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/*
 * calypso_rif.h - Calypso Radio InterFace (RIF), DSP view (XIO space).
 *
 * Sources: CAL207 "Register Mapping" §12 (ti-calypso2.pdf), CAL000 §3.7.1 and
 * §5.1 (ti-calypso1.pdf).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef CALYPSO_RIF_H
#define CALYPSO_RIF_H

#include <stdint.h>
#include <stdbool.h>
#include "calypso_c54x.h"

/* XIO addresses, §12.1 (Table 19). */
#define RIF_XIO_DXR    0x0000   /* Transmit Data Register - 16b R/W */
#define RIF_XIO_DRR    0x0001   /* Receive Data Register - 16b R */
#define RIF_XIO_SPCX   0x0002   /* Control Register (TX) - 15b, reset 0x059E */
#define RIF_XIO_SPCR   0x0003   /* Control Register (RX) - 15b, reset 0x3CA2 */

/* PORTR PA,Smem / PORTW Smem,PA: return true when PA belongs to the RIF. */
bool calypso_rif_portr(C54xState *s, uint16_t pa, uint16_t *out);
bool calypso_rif_portw(C54xState *s, uint16_t pa, uint16_t val);

/* A burst arrives from the radio front end: the words are staged and flow into the receive FIFO as
 * the DSP reads DRR. */
void calypso_rif_rx_burst(C54xState *s, const uint16_t *w, int n);

/* DMA drain path. */
int calypso_rif_drain(uint16_t *dst, int max);
int calypso_rif_level(void);
void calypso_rif_flush(void);   /* receive window closed: drop the rest */

#endif
