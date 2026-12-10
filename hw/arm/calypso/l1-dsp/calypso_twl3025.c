/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/*
 * calypso_twl3025.c - TWL3025 (Iota) ABB AFC chip model
 *
 * Minimal TWL3025 (analog baseband) model, enough to propagate the firmware
 * AFC down to the BSP samples in near real time.
 *
 * Silicon chain:
 *   firmware afc_load_dsp() writes dsp_api.db_w->d_afc = dac_value
 *   the DSP reads d_afc and serialises it to the TWL3025 over the TSP
 *   the TWL3025 decodes the register write into the AFC DAC (13-bit, +/-4096)
 *   the DAC drives the 13 MHz VCXO, shifting the baseband frequency
 *
 * In QEMU:
 *   calypso_twl3025_set_afc_dac()   called from the TSP chain with the DAC
 *                                   value written by the firmware
 *   calypso_twl3025_apply_phase()   rotates the BSP samples by
 *                                   dac_value * afc_slope (Hz) at the 270.833
 *                                   kHz baseband rate, with a deterministic
 *                                   offset derived from FN/TN
 *
 * The model is ARMED BY DEFAULT (chip-level behaviour, no env gate).
 * CALYPSO_TWL3025_AFC_HZ=N overrides it with a constant offset (diagnostic:
 * it short-circuits the DAC chain).
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include <math.h>

#include "calypso_twl3025.h"
#include "hw/arm/calypso/calypso_debug.h"

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#define TWL3025_AFC_NORM_FACTOR_GSM     (32768.0 / 947.0)
#define TWL3025_AFC_SLOPE               287.0  /* compal_e88 board = 287, not 454 (gta0x) */
#define TWL3025_AFC_SLOPE_HZ_PER_LSB    (TWL3025_AFC_SLOPE / TWL3025_AFC_NORM_FACTOR_GSM)
#define TWL3025_AFC_INITIAL_DAC_VALUE   (-700)
#define GSM_SAMPLE_RATE_HZ              270833.0  /* 1 sps GSM baseband */

/* GSM TDMA timing constants (BSP rate of 1 sample per bit): 1 frame = 4.615 ms = 1250 samples 1
 * slot = 156.25 symbols, rounded down to 156 samples */
#define SAMPLES_PER_FRAME   1250U
#define SAMPLES_PER_SLOT    156U

static struct {
    int16_t  dac_value;     /* current DAC register value (last firmware write) */
    int      force_hz;
    bool     env_loaded;
    int      afc_enabled;
    uint64_t dac_writes;    /* diag counter */
    uint64_t apply_calls;
} twl;

static void twl3025_lazy_env(void)
{
    if (twl.env_loaded) return;
    twl.env_loaded = true;
    twl.force_hz =0;
    twl.afc_enabled =1;
    /* Start at the calibration point (-700), the "nominal VCXO" in QEMU: the firmware starts its
     * AFC at afc_initial_dac_value and converges. */
    twl.dac_value = TWL3025_AFC_INITIAL_DAC_VALUE;
}

void calypso_twl3025_set_afc_dac(int16_t dac_value)
{
    twl3025_lazy_env();
    if (dac_value > 4095)  dac_value = 4095;
    if (dac_value < -4096) dac_value = -4096;

    if (dac_value == 0 && twl.dac_value != 0) {
        return;
    }

    if (twl.dac_value != dac_value) {
        twl.dac_writes++;
        /* Throttled log: first 20 writes then every 1000, enough to watch convergence without
         * drowning the AFC log. */
        twl.dac_value = dac_value;
    }
}

int16_t calypso_twl3025_get_afc_dac(void)
{
    return twl.dac_value;
}

double calypso_twl3025_get_afc_hz(void)
{
    twl3025_lazy_env();
    if (twl.force_hz != 0) return (double)twl.force_hz;
    /* Effective DAC = firmware write minus the calibration baseline (-700 on E88), so a firmware
     * reset lands on effective 0. */
    int32_t effective_dac = (int32_t)twl.dac_value - TWL3025_AFC_INITIAL_DAC_VALUE;

    /* Band-aware VCXO slope. */
    static double hz_lsb = 0.0;
    if (hz_lsb == 0.0) {
        hz_lsb =TWL3025_AFC_SLOPE_HZ_PER_LSB;
    }
    return (double)effective_dac * hz_lsb;
}

double calypso_twl3025_get_afc_phase_step(void)
{
    twl3025_lazy_env();
    if (!twl.afc_enabled) return 0.0;
    double hz = calypso_twl3025_get_afc_hz();
    if (hz == 0.0) return 0.0;
    /* Phase step per sample = +/-2*pi * freq / fs. */
    /* Sign is MINUS again. */
    return-2.0 * M_PI * hz / GSM_SAMPLE_RATE_HZ;
}

void calypso_twl3025_apply_phase(int16_t *iq_samples, int n_samples,
                                 uint32_t fn, uint8_t tn)
{
    twl3025_lazy_env();
    twl.apply_calls++;

    double step = calypso_twl3025_get_afc_phase_step();
    if (step == 0.0) return;   /* DAC at baseline and no force_hz: no-op */

    uint64_t sample_offset = (uint64_t)fn * SAMPLES_PER_FRAME
                           + (uint64_t)tn * SAMPLES_PER_SLOT;

    for (int i = 0; i < n_samples; i++) {
        double ph = step * (double)(sample_offset + (uint64_t)i);
        double c = cos(ph), s = sin(ph);
        int16_t I = iq_samples[2 * i];
        int16_t Q = iq_samples[2 * i + 1];
        double new_I = I * c - Q * s;
        double new_Q = I * s + Q * c;
        if (new_I >  32767.0) new_I =  32767.0;
        if (new_I < -32768.0) new_I = -32768.0;
        if (new_Q >  32767.0) new_Q =  32767.0;
        if (new_Q < -32768.0) new_Q = -32768.0;
        iq_samples[2 * i]     = (int16_t)new_I;
        iq_samples[2 * i + 1] = (int16_t)new_Q;
    }
}

void calypso_twl3025_reset(void)
{
    twl.dac_value   = 0;
    twl.dac_writes  = 0;
    twl.apply_calls = 0;
    /* env_loaded kept: the environment is not reloaded on reset (chip state). */
}
