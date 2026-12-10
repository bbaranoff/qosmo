/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
#ifndef HW_ARM_CALYPSO_L1_OPS_H
#define HW_ARM_CALYPSO_L1_OPS_H

#include <stdint.h>
#include <stdbool.h>

typedef struct CalypsoL1Ops {
    /* Short name of the layer 1, for traces: "grgsm", "c54x", ... */
    const char *name;

    /* End of calypso_machine_init(). */
    void (*init)(const char *firmware_elf);

    /* On every lowering of the TPU frame IRQ, i.e. */
    void (*frame_tick)(void);

    /* 16-bit read in the API RAM window, BEFORE the value goes to the ARM. */
    bool (*api_read_override)(uint32_t off, uint16_t *out);

    bool (*si_valid)(void);

    /* Frame number as seen by the L1 (l1s). */
    uint32_t (*l1s_fn)(void);

    /* The firmware just wrote d_burst_d / d_rach / d_dsp_page. */
    void (*burst_written)(uint16_t d_burst_d);
    void (*rach_written)(uint16_t d_rach, uint32_t fn);
    void (*page_written)(uint16_t d_dsp_page);

    /* EVERY 16-bit write in the API RAM window, after the platform has stored it. */
    void (*api_write_observed)(uint32_t off, uint16_t val, unsigned size);

    /* A byte went out on the modem UART (sercomm). */
    void (*uart_tx_byte)(uint8_t ch);
} CalypsoL1Ops;

/* To be called by the layer 1 from a constructor or its own type_init, hence BEFORE
 * calypso_machine_init(). */
void calypso_l1_register(const CalypsoL1Ops *ops);

/* Name of the active L1, or "aucune" (none). */
const char *calypso_l1_name(void);

/* The accessors the platform uses. */
void calypso_l1_do_init(const char *firmware_elf);
void calypso_l1_do_frame_tick(void);
bool calypso_l1_do_api_read_override(uint32_t off, uint16_t *out);
bool calypso_l1_do_si_valid(void);
uint32_t calypso_l1_do_l1s_fn(void);
void calypso_l1_do_burst_written(uint16_t d_burst_d);
void calypso_l1_do_rach_written(uint16_t d_rach, uint32_t fn);
void calypso_l1_do_page_written(uint16_t d_dsp_page);
void calypso_l1_do_api_write_observed(uint32_t off, uint16_t val, unsigned size);
void calypso_l1_do_uart_tx_byte(uint8_t ch);

void calypso_l1_disable(const char *why);

#endif
