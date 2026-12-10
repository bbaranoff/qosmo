/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/* Fake air: the ARFCN the phone is tuned to, from QEMU to c54x_exe.
 *
 * The synthesizer (TRF6151, PLL/PWR registers) is programmed by the TPU, hence in
 * QEMU (calypso_tsp.c), while the bursts enter the DSP in c54x_exe (calypso_bsp.c).
 * QEMU writes every programming (frame, position in the frame in qbits, ARFCN) into
 * a ring in shared memory; c54x_exe looks up the ARFCN of the window it is filling
 * and delivers noise away from the cell frequency (CALYPSO_FAUX_AIR=<arfcn>).
 * One file per instance: each instance has its own /dev/shm. */
#ifndef CALYPSO_RF_ARFCN_H
#define CALYPSO_RF_ARFCN_H

#include <stdint.h>

#define CALYPSO_RF_ARFCN_SHM    "/dev/shm/calypso_rf_arfcn"
#define CALYPSO_RF_ARFCN_MAGIC  0x52464132u   /* "RFA2": layout with RX gain */
#define CALYPSO_RF_ARFCN_N      64u

typedef struct {
    uint32_t fn;        /* QEMU frame (the PONT_TICK one) */
    int16_t  qbit;      /* position of the MOVE in the frame (TPU sequencer) */
    int16_t  arfcn;     /* calypso_trf6151_arfcn(), -1 if unknown */
    int16_t  gain_db;
    /* calypso_trf6151_rf_flags(): bit 15 RX mode, bit 14 TX mode, bit 13 UPLINK frequency (ARFCN in
     * bits 0..10). */
    int16_t  reserve;
} CalypsoRfProg;

typedef struct {
    uint32_t magic;
    volatile uint32_t widx;                    /* total number of entries written */
    CalypsoRfProg e[CALYPSO_RF_ARFCN_N];
} CalypsoRfArfcnShm;

#endif
