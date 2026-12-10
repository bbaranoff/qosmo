/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/* calypso_twl3025.h — TWL3025 ABB AFC propagation API. */
#ifndef CALYPSO_TWL3025_H
#define CALYPSO_TWL3025_H

#include "qemu/osdep.h"

/* Set the DAC value (TWL3025 register as decoded from the DSP TSP stream). */
void calypso_twl3025_set_afc_dac(int16_t dac_value);

/* Read the current DAC (signed, +/-4095). */
int16_t calypso_twl3025_get_afc_dac(void);

/* Get current AFC offset in Hz (DAC * slope). */
double calypso_twl3025_get_afc_hz(void);

/* Phase step per sample (rad) for the sample rotation in the BSP receive path. */
double calypso_twl3025_get_afc_phase_step(void);

/* Apply the AFC rotation in place to N I/Q samples (interleaved int16). */
void calypso_twl3025_apply_phase(int16_t *iq_samples, int n_samples,
                                 uint32_t fn, uint8_t tn);

/* Reset the DAC and the sample counters. */
void calypso_twl3025_reset(void);

#endif
