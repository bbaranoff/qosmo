/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
#ifndef CALYPSO_GMSK_H
#define CALYPSO_GMSK_H
#include <stdint.h>
/* Modulates n bits as GMSK BT=0.3 (3GPP 45.004), one complex sample per symbol, interleaved int16
 * I,Q. */
void gmsk_moduler(const uint8_t *bits, int n, int amp, double phase0, double decalage, int16_t *iq);
/* Symmetric widening of a 1-sample/symbol burst, in place: y[n] = (x[n] + a (x[n-1] + x[n+1])) / (1
 * + 2a), n = number of complex samples. */
void gmsk_elargir(int16_t *iq, int n, double a);
/* oversampled GMSK + 3rd-order Butterworth low-pass (fc in kHz) + decimation at `decalage` */
void gmsk_moduler_filtre(const uint8_t *bits, int n, int amp, double phase0, double decalage, double fc_khz, int16_t *iq);
#endif
