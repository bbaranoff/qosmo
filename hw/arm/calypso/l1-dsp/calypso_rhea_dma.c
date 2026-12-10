/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/*
 * calypso_rhea_dma.c - Calypso RHEA DMA controller, MCU side (FFFF:FC00).
 *
 * WHY THIS FILE EXISTS
 * --------------------
 * Measured: the DSP firmware drives the RIF correctly (the two-write RRST
 * sequence of §12.6, SPCR read-back, reaction on a non-empty FIFO) but keeps
 * both RINT_MASK and RDMA_MASK at 1 for the whole run and never reads DRR. It
 * sees that data is there and does not take it through the serial port, so the
 * data must arrive in memory - §3.7.1, "API interface for radio data in DMA
 * mode (buffered mode with data block transfer)".
 *
 * [2026-08-03, run native_twl] The ARM writes exactly one thing in this window:
 *     ALLOC_CONFIG <- 0x000C  ->  channel1=DSP channel2=DSP channel3/4=ARM
 * It hands both RIF channels to the DSP and keeps the two UART channels.
 * Crossed with §6 Table 2 (channels 0..3: 0=RIF_DMA_REQ_X, 1=RIF_DMA_REQ_R,
 * 2/3=UARTs) and §11 (registers DMA1..DMA4), the consistent reading is
 * DMA1=RIF TX, DMA2=RIF RX, DMA3/DMA4=UARTs - §6 numbers from 0, §11 from 1.
 * The alternative (DMA1=RIF RX, DMA2=UART) would hand a UART channel to the
 * DSP, which makes no sense for this firmware; it stays possible and is settled
 * by the RAD/AAD values actually written.
 *
 * Consequence (§11.3): "The DMA transfer configuration registers are connected
 * to either the ARM Rhea bus OR TO THE DSP RHEA BUS regarding the corresponding
 * DMA_ALLOC flag." The ARM therefore never writes DMA1_AAD: the registers of
 * the handed-over channels live at XIO:FC10 / XIO:FC20, on the DSP side. Hence
 * the calypso_rhea_dma_xio() bridge below - same register bank, second bus.
 *
 * WHAT THIS MODULE DOES
 * Stores and returns the §11 registers with their reset values, and logs every
 * decoded write. DMA_START itself runs no transfer: the RX transfer happens in
 * calypso_rhea_dma_rx_request() when a burst reaches the RIF (see the block
 * above that function).
 *
 * MAP (§11.1, Table 18) - 0x100 window from FFFF:FC00:
 *   +0x00 CONTROLLER_CONFIG   6b R/W   DMA_BURST(4:2)=1, PRIORITY_ENABLE(5)=1
 *   +0x02 ALLOC_CONFIG        4b R/W   reset 1111 = all 4 channels owned by ARM
 *   +0x10 DMA1_RAD           16b R/W   RHEA_START(10:0) + RHEA_CS(15:11)
 *   +0x12 DMA1_RDPTH         11b R/W   Rhea buffer depth, in BYTES
 *   +0x14 DMA1_AAD           12b R/W   start of the RX buffer in the API,
 *                                      "The address is always expressed in Bytes"
 *   +0x16 DMA1_ALGTH         12b R/W   API page length, in bytes
 *   +0x18 DMA1_CTRL          13b       reset 0x04A2 (see below)
 *   +0x1A DMA1_CUR_OFFSET_API 12b R    current offset
 *   ... channels 2/3/4 at +0x20 / +0x30 / +0x40.
 *
 * DMAn_CTRL (§11.3.5) - the documented reset string "0 0100 1?10 0010" resolves
 * field by field to 0x04A2, which validates the field list:
 *   0 ENABLE=0 - 1 IDLE=1 (R) - 2 ONE_SHOT=0 - 3 FIFO_MODE=0 - 4 CURRENT_PAGE=0
 *   5 MAS=1 (16-bit transfers) - 6 DMA_START (W, always reads back 0)
 *   7 IRQ_MODE=1 - 8 IRQ_STATE=0 (R) - 9 RHEA_ERROR=0 (R)
 *   10 DIRECTION=1 -> "Transactions are done on Rhea -> API" - 12:11 PRIORITY=00
 * The "?" in the doc is DMA_START, which always reads back zero. DIRECTION=1 at
 * reset confirms the expected direction for radio reception: peripheral -> API.
 *
 * Doc inconsistency, flagged rather than hidden: Table 18 gives
 * CONTROLLER_CONFIG reset as "11 111?" while the §11.2.1 field list gives
 * DMA_BURST=0x1 and PRIORITY_ENABLE=1, i.e. 0b100100 = 0x24. The field list is
 * the more precise of the two and is what CTRLCFG_RESET follows.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include "hw/arm/calypso/calypso_debug.h"
#include "calypso_rhea_dma.h"
#include "calypso_rif.h"
#include "calypso_c54x.h"
#include "calypso_bsp.h"

#include <stdio.h>
#include <stdlib.h>

#define RD_CTRL_CFG   0x00
#define RD_ALLOC_CFG  0x02
#define RD_CH_BASE(n) (0x10 + 0x10 * (n))   /* n = 0..3 -> 0x10 0x20 0x30 0x40 */
#define RD_RAD        0x0
#define RD_RDPTH      0x2
#define RD_AAD        0x4
#define RD_ALGTH      0x6
#define RD_CTRL       0x8
#define RD_CUR_OFF    0xA

#define CTRL_RESET    0x04A2
#define CTRLCFG_RESET 0x0024
#define ALLOC_RESET   0x000F

/* DMAn_CTRL fields */
#define CTRL_ENABLE       (1u << 0)
#define CTRL_IDLE         (1u << 1)
#define CTRL_ONE_SHOT     (1u << 2)
#define CTRL_FIFO_MODE    (1u << 3)
#define CTRL_CURRENT_PAGE (1u << 4)
#define CTRL_MAS          (1u << 5)
#define CTRL_DMA_START    (1u << 6)
#define CTRL_IRQ_MODE     (1u << 7)
#define CTRL_IRQ_STATE    (1u << 8)
#define CTRL_RHEA_ERROR   (1u << 9)
#define CTRL_DIRECTION    (1u << 10)

/* Read-only bits: kept by the model, never overwritten by the ARM. */
#define CTRL_RO_MASK  (CTRL_IDLE | CTRL_IRQ_STATE | CTRL_RHEA_ERROR)

static struct {
    bool     init;
    bool     irq_any;     /* some channel has IRQ_STATE: read on every DSP instruction */
    uint16_t ctrl_cfg, alloc_cfg;
    struct { uint16_t rad, rdpth, aad, algth, ctrl, cur_off; } ch[4];
    unsigned n_wr, n_rd, n_start;
} rd;
/* rd.irq_any follows IRQ_STATE of the four channels; recomputed wherever a bit may drop. */
static void irq_recalc(void)
{
    rd.irq_any = false;
    for (int i = 0; i < 4; i++)
        if (rd.ch[i].ctrl & CTRL_IRQ_STATE) rd.irq_any = true;
}
static C54xState *rd_dsp;   /* the DSP served by the last request (for pumps) */
static int rd_skip_pending;
static int arm_skip_words(void)
{
    return 0;
}

static void rhea_dma_init(void)
{
    if (rd.init)
        return;
    rd.init = true;
    rd.ctrl_cfg  = CTRLCFG_RESET;
    rd.alloc_cfg = ALLOC_RESET;
    for (int i = 0; i < 4; i++)
        rd.ch[i].ctrl = CTRL_RESET;
}

/* Translates the API address (in BYTES, §11.3.3) into both useful frames. */
static void log_aad(int n, uint16_t aad)
{
}

static void log_ctrl(int n, uint16_t v)
{
}

uint64_t calypso_rhea_dma_read(void *opaque, hwaddr off, unsigned size)
{
    (void)opaque; (void)size;
    rhea_dma_init();

    uint16_t v = 0;
    if (off == RD_CTRL_CFG)       v = rd.ctrl_cfg;
    else if (off == RD_ALLOC_CFG) v = rd.alloc_cfg;
    else {
        for (int n = 0; n < 4; n++) {
            hwaddr b = RD_CH_BASE(n);
            if (off < b || off > b + RD_CUR_OFF)
                continue;
            switch (off - b) {
            case RD_RAD:     v = rd.ch[n].rad;     break;
            case RD_RDPTH:   v = rd.ch[n].rdpth;   break;
            case RD_AAD:     v = rd.ch[n].aad;     break;
            case RD_ALGTH:   v = rd.ch[n].algth;   break;
            /* DMA_START: "Reading of this bit is always equal to zero" (§11.3.5) */
            case RD_CTRL:
                v = rd.ch[n].ctrl & (uint16_t)~CTRL_DMA_START;
                /* IRQ_STATE and RHEA_ERROR are cleared on read, CAL207 §11.3.5 for both bits: "0 =
                 * cleared after being read". */
                if (rd.ch[n].ctrl & (CTRL_IRQ_STATE | CTRL_RHEA_ERROR)) {
                    /* Cap of 4000 lines with the counters attached: the ratio "completed /
                     * acknowledged transfers" tells whether the ROM's queues overflow. */
                    rd.ch[n].ctrl &= (uint16_t)~(CTRL_IRQ_STATE | CTRL_RHEA_ERROR);
                    irq_recalc();
                }
                break;
            case RD_CUR_OFF: v = rd.ch[n].cur_off; break;
            default: break;
            }
            break;
        }
    }
    if (rd.n_rd++ < 40)
        ;
    return v;
}

void calypso_rhea_dma_write(void *opaque, hwaddr off, uint64_t val, unsigned size)
{
    (void)opaque; (void)size;
    rhea_dma_init();

    uint16_t v = (uint16_t)val;
    rd.n_wr++;

    if (off == RD_CTRL_CFG) {
        rd.ctrl_cfg = v & 0x003F;
        return;
    }
    if (off == RD_ALLOC_CFG) {
        rd.alloc_cfg = v & 0x000F;
        return;
    }

    for (int n = 0; n < 4; n++) {
        hwaddr b = RD_CH_BASE(n);
        if (off < b || off > b + RD_CUR_OFF)
            continue;
        switch (off - b) {
        case RD_RAD:
            rd.ch[n].rad = v;
            break;
        case RD_RDPTH:
            rd.ch[n].rdpth = v & 0x07FF;
            break;
        case RD_AAD:
            /* Logged unmasked: AAD is the answer to "where must the burst land". */
            rd.ch[n].aad = v & 0x0FFF;
            log_aad(n, v);
            break;
        case RD_ALGTH:
            rd.ch[n].algth = v & 0x0FFF;
            break;
        case RD_CTRL: {
            uint16_t keep = rd.ch[n].ctrl & CTRL_RO_MASK;
            uint16_t before = rd.ch[n].ctrl;
            rd.ch[n].ctrl = (uint16_t)((v & ~CTRL_RO_MASK & 0x1FFF) | keep);
            if (n == 1 && ((v ^ before) & (CTRL_ENABLE | CTRL_ONE_SHOT))) {
                extern uint32_t calypso_trx_get_fn(void);
            }
            if (n == 1 && (v & CTRL_ENABLE) && !(before & CTRL_ENABLE) && !(v & CTRL_ONE_SHOT))
                rd_skip_pending = arm_skip_words();      /* FB search armed: set the TOA origin */
            bool inerte = (rd.ch[n].ctrl == before) && !(v & CTRL_DMA_START);
            if (inerte) {
                break;
            }
            log_ctrl(n, v);
            if (v & CTRL_DMA_START) {
                rd.n_start++;
            }
            break;
        }
        case RD_CUR_OFF:
            /* Read-only (§11.3.6): the write is ignored. */
            break;
        default:
            break;
        }
        return;
    }

}

static void rhea_abort_impl(const char *why)
{
    rd.ch[1].ctrl |= CTRL_RHEA_ERROR;
}
#define rhea_abort(w) rhea_abort_impl(w)

/* DARAM address the ROM actually programs into DMA2 (the RX channel). */
uint16_t calypso_rhea_dma_get_daram(void)
{
    if (!(rd.ch[1].ctrl & CTRL_ENABLE) && rd.ch[1].aad == 0) return 0;
    if (rd.ch[1].aad == 0) return 0;
    return (uint16_t)(0x800u + ((rd.ch[1].aad & 0x0FFFu) / 2u));
}

/* Page length actually programmed by the DSP, in words. */
uint16_t calypso_rhea_dma_get_len_words(void)
{
    if (rd.ch[1].algth == 0) return 0;
    return (uint16_t)(rd.ch[1].algth / 2u);
}

/* INT10n is a LEVEL line (CAL000 §5.1): asserted while any channel holds IRQ_STATE. */
bool calypso_rhea_dma_irq_level(void)
{
    return rd.irq_any;   /* false before init: rd is zero */
}

void calypso_rhea_dma_rx_request(C54xState *s)
{
    rhea_dma_init();

    const int n = 1;                 /* DMA2 = RIF RX channel (§6 Table 2) */
    uint16_t ctrl = rd.ch[n].ctrl;
    if (s) rd_dsp = s;

    /* The IDLE bit is driven by the HARDWARE, CAL207 §11.3.5: "1 IDLE: 0 = DMA transfer is running
     * / 1 = DMA channel is idle", access R, reset 1. */

    /* Only serve what the firmware has actually armed. */
    if (!(ctrl & CTRL_ENABLE)) {
        return;
    }
    if (!(ctrl & CTRL_DIRECTION)) {
        return;
    }

    /* ALGTH is a length in BYTES (§11.3.3); API memory is addressed in words. */
    int max_words = rd.ch[n].algth ? (int)(rd.ch[n].algth / 2) : 0;
    if (max_words <= 0) {
        rhea_abort("ALGTH zero");   /* BEFORE the if: the hardware state must not depend on a log cap. */
        return;
    }

    uint16_t *api = s ? s->api_ram : NULL;
    if (!api) {
        rhea_abort("API memory missing");
        return;
    }

    unsigned dst_idx = (rd.ch[n].aad & 0x0FFF) / 2;
    if (dst_idx + (unsigned)max_words > C54X_API_SIZE) {
        max_words = (int)(C54X_API_SIZE - dst_idx);
        if (max_words <= 0) {
            rhea_abort("AAD outside API window");
            return;
        }
    }

    static uint16_t buf[4096];
    if (max_words > (int)(sizeof(buf) / sizeof(buf[0])))
        max_words = (int)(sizeof(buf) / sizeof(buf[0]));

    /* PAGE CHAINING (§11.3.5 CURRENT_PAGE). */
    rd.ch[n].ctrl &= (uint16_t)~CTRL_IDLE;      /* 0 = transfer running */
    /* What the receiver already held BEFORE this transfer, and how each page filled. */
    calypso_rif_level();
    int got_page[8] = {0};
    int premier_nz = -1;
    int total = 0, pages = 0;
    /* Non-zero words are accumulated page by page: `buf` holds ONLY the last page (max_words
     * words), so scanning buf[0..total[ would read leftovers. */
    int nz_total = 0;
    uint16_t head8[8] = {0};
    const bool one_shot = (ctrl & CTRL_ONE_SHOT) != 0;
    if (!one_shot && (ctrl & CTRL_IRQ_STATE)) {
        /* Restore IDLE before returning. */
        rd.ch[n].ctrl |= CTRL_IDLE;
        return;
    }
    if (!one_shot && rd_skip_pending > 0) {
        static uint16_t poubelle[256];
        while (rd_skip_pending > 0) {
            int m = rd_skip_pending < 256 ? rd_skip_pending : 256;
            int g = calypso_rif_drain(poubelle, m);
            if (g <= 0) break;
            rd_skip_pending -= g;
        }
        if (rd_skip_pending > 0) {              /* origin not reached yet: nothing to store */
            rd.ch[n].ctrl |= CTRL_IDLE;
            return;
        }
    }
    for (;;) {
        if (!one_shot && calypso_rif_level() < max_words)
            break;                                /* wait for a full page */
        int got = calypso_rif_drain(buf, max_words);
        if (got <= 0)
            break;

        /* Pages are written CONTIGUOUSLY, page k -> dst_idx + k*96, not ping-ponged. */
        /* Ping-pong is the default again: page 0 at AAD, page 1 at AAD+ALGTH, following
         * CURRENT_PAGE (§11.3.5). */
        unsigned pdst = dst_idx;
        if (rd.ch[n].ctrl & CTRL_CURRENT_PAGE)
            pdst = dst_idx + (unsigned)max_words;   /* 2nd API page = AAD+ALGTH */
        /* Does the burst DMA ever land ON a_sch? */
        for (int i = 0; i < got; i++)
            if (pdst + (unsigned)i < C54X_API_SIZE)
                api[pdst + i] = buf[i];

        for (int i = 0; i < got; i++)
            if (buf[i]) nz_total++;
        if (pages == 0)
            for (int i = 0; i < 8 && i < got; i++) head8[i] = buf[i];
        /* Where the burst actually STARTS inside the window. */
        if (premier_nz < 0)
            for (int i = 0; i < got; i++)
                if (buf[i]) { premier_nz = total + i; break; }

        if (pages < 8) got_page[pages] = got;
        total += got;
        pages++;
        rd.ch[n].cur_off = (uint16_t)(got * 2);
        rd.ch[n].ctrl ^= CTRL_CURRENT_PAGE;      /* §11.3.5: next page */

        if (one_shot)
            break;                                /* a single page, then the interrupt */
        if (!(rd.ch[n].ctrl & CTRL_CURRENT_PAGE))
            break;                                /* both pages full: interrupt, let the ISR consume */
        if (got < max_words)
            break;                                /* receiver emptied before the page filled */
        if (pages >= 64) {
            break;
        }
    }

    if (total <= 0) {
        rd.ch[n].ctrl |= CTRL_IDLE;            /* nothing transferred -> idle */
        return;
    }

    /* §11.3.5: transfer complete -> IRQ_STATE set, DMA_START drops. */
    rd.ch[n].ctrl = (uint16_t)((rd.ch[n].ctrl | CTRL_IRQ_STATE | CTRL_IDLE)
                               & ~CTRL_DMA_START);   /* done -> IDLE=1 */
    rd.irq_any = true;
    if (rd.ch[n].ctrl & CTRL_ONE_SHOT) {
        rd.ch[n].ctrl &= (uint16_t)~CTRL_ENABLE;
        calypso_rif_flush();             /* window closed: the radio stops receiving */
    }

    /* Sample the payload, not just the plumbing, on the SAME cadence as the TRANSFERT line above,
     * so every sample matches a logged transfer. */

    /* §11.3.5 IRQ_MODE: the firmware decides whether it wants the interrupt. */
    if ((rd.ch[n].ctrl & CTRL_IRQ_MODE) && s) {
        c54x_interrupt_ex(s, C54X_IT_DMA_VEC, C54X_IT_DMA_BIT);
    }
}

bool calypso_rhea_dma_rx_armed(void)
{
    rhea_dma_init();
    uint16_t ctrl = rd.ch[1].ctrl;
    return (ctrl & CTRL_ENABLE) && (ctrl & CTRL_DIRECTION);
}

bool calypso_rhea_dma_one_shot(void)
{
    rhea_dma_init();
    uint16_t ctrl = rd.ch[1].ctrl;
    return (ctrl & CTRL_ENABLE) && (ctrl & CTRL_ONE_SHOT);
}

int calypso_rhea_dma_pump(C54xState *s)
{
    rhea_dma_init();
    if (s) rd_dsp = s; else s = rd_dsp;
    uint16_t ctrl = rd.ch[1].ctrl;
    if (!(ctrl & CTRL_ENABLE) || !(ctrl & CTRL_DIRECTION) || (ctrl & CTRL_ONE_SHOT))
        return 0;
    int page = rd.ch[1].algth / 2;
    if (page <= 0) return 0;
    int besoin = (ctrl & CTRL_CURRENT_PAGE) ? page : 2 * page;
    if (calypso_rif_level() < besoin) return 0;
    int avant = calypso_rif_level();
    calypso_rhea_dma_rx_request(s);
    return calypso_rif_level() < avant;
}

/* XIO bridge: the SAME register bank, seen from the DSP Rhea bus. */
bool calypso_rhea_dma_xio(bool write, uint16_t pa, uint16_t *val, uint16_t pc)
{
    if (pa < 0xFC00 || pa > 0xFCFF)
        return false;
    hwaddr off = pa - 0xFC00;
    /* Dedupe, do not cap. */
    {
        struct seen { uint16_t pa, pc; uint8_t wr; unsigned long long n; };
        static struct seen tab[64];
        static int ntab = 0;
        int i, found = -1;
        for (i = 0; i < ntab; i++)
            if (tab[i].pa == pa && tab[i].pc == pc && tab[i].wr == (write ? 1 : 0))
                { found = i; break; }
        if (found < 0) {
            if (ntab < 64) { tab[ntab].pa = pa; tab[ntab].pc = pc;
                             tab[ntab].wr = write ? 1 : 0; tab[ntab].n = 1;
                             found = ntab++; }
        } else {
            tab[found].n++;
        }
    }
    if (write) {
        calypso_rhea_dma_write(NULL, off, *val, 2);
    } else {
        *val = (uint16_t)calypso_rhea_dma_read(NULL, off, 2);
    }
    return true;
}
