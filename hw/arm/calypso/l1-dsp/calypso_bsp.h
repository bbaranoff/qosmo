/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/*
 * Calypso BSP/RIF DMA - public interface.
 *
 * Faithful path for downlink I/Q samples between sercomm_gate (the QEMU
 * surrogate of the IOTA RF frontend wired through calypso-ipc-device) and the
 * Calypso DSP DARAM. No NDB result hacking: the DSP code itself is expected to
 * find FB/SB and post the results in the NDB.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_ARM_CALYPSO_BSP_H
#define HW_ARM_CALYPSO_BSP_H

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>

struct C54xState;

/* Initialise the BSP DMA module. */
void calypso_bsp_init(struct C54xState *dsp);

void calypso_bsp_set_tpu_offset(int qbits);
/* Dedicated channel announced by QEMU (PONT_DCCH): kind 0 = SDCCH/4, 1 = SDCCH/8, 0xFF (or tn <= 0)
 * = released. */
void calypso_bsp_set_dedie(int tn, int genre, int ss);
void calypso_bsp_toa_feedback(int toa);
int calypso_bsp_trx_calage(uint32_t fn_sb, uint32_t tick);
int calypso_bsp_trx_ul_prothese(uint16_t *dspdata, uint32_t tick, int w_page);   /* TRX mode: exact bits of the uplink burst in the result page (pont.c, phase A) */   /* TRX mode: fn/tick offset since the SB sent (pont.c) */
int  calypso_bsp_service(uint32_t current_fn);
int  calypso_bsp_sb_retenter(void);
int  calypso_bsp_nb_retenter(void);
void calypso_bsp_off_mobile_a5fn(uint32_t tick, uint32_t fn);
unsigned calypso_bsp_dedie_entrees(void);
void calypso_bsp_dfn_observe(uint32_t tick, uint16_t dfn, uint16_t task_d);   /* mobile fn (d_fn) */
/* Hot-tunable setting: NAME=value in /dev/shm/calypso_reglages (re-read when it changes), else the
 * environment variable NAME, else the default. */
int calypso_reglage(const char *nom, int defaut);
int calypso_bsp_tch_dernier_fn(uint32_t *fn);              /* last TCH burst delivered (0 outside TCH) */
int calypso_bsp_tch_burst(uint32_t fn, uint8_t bits[148]); /* its bits, 128 frames of history */
void calypso_bsp_off_mobile_rac(uint32_t tick, uint32_t fn42432);   /* RA_C from the L1 trace */   /* count of TI dedicated-mode entries */   /* exact fn of the dedicated channel */
int  calypso_bsp_fn_mobile_du_tick(uint32_t tick, uint32_t *fn);   /* fn learnt at the last SB */   /* NB kept in TI dedicated mode */
void calypso_bsp_sb_trace(unsigned ticks);   /* trace every SCH for n ticks ([sbwin]) */     /* redeliver an SCH held back for lack of armed DMA; 1 if delivered (pont.c, pump loop) */  /* drains UDP 6702 and delivers the current frame (standalone host) */

/* Receive a downlink burst. */
FILE *calypso_bsp_enreg_fichier(void);
void calypso_bsp_rx_burst(uint8_t tn, uint32_t fn,
                          const int16_t *iq, int n_int16);

void calypso_bsp_set_remplissage(const int16_t *iq, int n_int16);

/* Transmit an uplink burst - symmetric to rx_burst. */
bool calypso_bsp_tx_burst(uint8_t tn, uint32_t fn, uint8_t bits[148]);

/* Build a RACH access burst (148 bits) by reading d_rach from NDB and channel-encoding it via
 * libosmocoding (gsm0503_rach_ext_encode). */
bool calypso_bsp_tx_rach_burst(uint32_t fn, uint8_t bits[148]);
bool calypso_bsp_send_rach_ra(uint8_t ra, uint8_t bsic, uint32_t fn, uint8_t tn);  /* uplink RACH built from d_rach */

uint16_t calypso_bsp_get_daram_addr(void);
uint32_t calypso_bsp_get_last_fn(void);
int calypso_bsp_fn_bts_du_tick(uint32_t tick, uint32_t *fn_bts);
uint16_t calypso_bsp_get_daram_len(void);

int calypso_bsp_verif_compare(uint32_t *fn, uint16_t *addr, int *n, int *age);
uint16_t calypso_bsp_verif_last_page(void);
uint8_t  calypso_bsp_get_last_att(void);

/* Send UL burst via UDP to BTS */
void calypso_bsp_send_ul(uint8_t tn, uint32_t fn, const uint8_t bits[148]);

/* Deliver buffered DL bursts when BDLENA windows are available. */
void calypso_bsp_deliver_buffered(uint32_t current_fn);

/* FB-STREAM: pops the next (I,Q) pair from the ring of decimated FCCH samples fed by the DL bursts. */
bool calypso_bsp_fb_stream_next(uint16_t *outI, uint16_t *outQ);

uint16_t calypso_bsp_rssi_apm(void);
uint16_t calypso_bsp_rssi_apm_k(int k);
int calypso_bsp_pm_mav_texte(char *buf, size_t n);
int calypso_bsp_pm_mav_fort(void);
uint16_t calypso_bsp_rssi_apm_suivante(int *depile_mav);
/* realistic air + AGC: the D_PM written by the DSP (a_serv_demod[1]) brought back to the level of
 * the last burst */
uint16_t calypso_bsp_air_dpm(uint16_t val);

int calypso_bsp_fenetre_tn(void);
#endif
