/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/*
 * Calypso BSP/RIF DMA module — implementation.
 *
 * On real hardware the BSP (Baseband Serial Port) is a synchronous serial
 * link that DMA-feeds I/Q samples from the IOTA RF frontend into C54x
 * DSP DARAM. The DSP code (FB/SB/burst detection in PROM0) reads them
 * from a fixed DARAM buffer and posts results into the NDB.
 *
 * In QEMU, DL bursts arrive via UDP (TRXDv0 from calypso-ipc-device on port 5702).
 * This module owns that socket, decodes the TRXDv0 header, converts hard
 * bits to I/Q samples, and DMA-writes them into DSP DARAM.
 *
 * L1CTL control (DLCI 5) goes through the UART — bursts never touch UART.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "qemu/osdep.h"
#include <math.h>
#include "qemu/main-loop.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>   /* inet_aton */
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>   /* calypso_reglage */
#include <poll.h>
#include "qemu/timer.h"
#include "calypso_bsp.h"
#include "calypso_rhea_dma.h"
#include "calypso_rif.h"
#include "calypso_c54x.h"
#include "hw/arm/calypso/calypso_iota.h"
#include "hw/arm/calypso/calypso_invariants.h"
#include "calypso_twl3025.h"
#include "hw/arm/calypso/calypso_trx.h"
#include "calypso_tint0.h"  /* GSM_HYPERFRAME */
#include "calypso_full_pcb.h"  /* DARAM lock helpers */
#include "hw/arm/calypso/calypso_trf6151.h"   /* RF calibration behind the a_pm model (calypso_bsp_rssi_apm) */

/* Forward decls for env-gated helpers pre-warmed in calypso_bsp_init(). */
static uint32_t d_rach_word_offset(void);
static int rach_force_bsic(void);

#include "hw/arm/calypso/calypso_debug.h"
#include "calypso_gmsk.h"

/* calypso_api.h declares it but pulls in all the QEMU state: bare prototype. */
extern uint32_t calypso_trx_get_fn(void);

/* DARAM write stamp, published for the c54x memory dump. */
unsigned calypso_daram_last_fn;
unsigned g_depot_fn, g_depot_seq;

#define BSP_TRXD_PORT  6702

#define BSP_FBS_RING 16384              /* power of two */
static int16_t  bsp_fbs[BSP_FBS_RING];
static uint32_t bsp_fbs_wr, bsp_fbs_rd;
static uint16_t bsp_last_mav;           /* MAV(|I|+|Q|) of the last DL burst */

/* Feed the FB-STREAM ring and the magnitude measurement from a raw DL burst (cs16, `n` interleaved
 * I,Q int16). */
static void bsp_iq_publish(const int16_t *iq, int n)
{
    if (!iq || n <= 0) {
        return;
    }

    /* Burst MAV -> a_pm (header §2). */
    {
        uint64_t acc = 0;
        for (int i = 0; i < n; i++) {
            int v = iq[i];
            acc += (v < 0) ? (uint32_t)(-v) : (uint32_t)v;
        }
        uint32_t mav = (uint32_t)(acc / (uint32_t)n);
        if (mav >= 64) {
            bsp_last_mav = (mav > 0xffff) ? 0xffff : (uint16_t)mav;
        }
    }

    /* FB-STREAM ring (header §1). */
    {
        static int on = -1, decim = 4;
        if (on < 0) {
            on =0;
            if (decim < 1) {
                decim = 1;
            }
        }
        if (!on) {
            return;
        }
        int nonzero = 0;
        for (int i = 0; i < n && i < 64; i++) {
            if (iq[i]) {
                nonzero = 1;
                break;
            }
        }
        if (!nonzero) {
            return;
        }
        for (int k = 0; 2 * (k * decim) + 1 < n; k++) {
            bsp_fbs[bsp_fbs_wr++ & (BSP_FBS_RING - 1)] = iq[2 * (k * decim)];
            bsp_fbs[bsp_fbs_wr++ & (BSP_FBS_RING - 1)] = iq[2 * (k * decim) + 1];
        }
    }
}

bool calypso_bsp_fb_stream_next(uint16_t *outI, uint16_t *outQ)
{
    if (bsp_fbs_rd + 1 >= bsp_fbs_wr) {
        return false;
    }
    *outI = (uint16_t)bsp_fbs[bsp_fbs_rd++ & (BSP_FBS_RING - 1)];
    *outQ = (uint16_t)bsp_fbs[bsp_fbs_rd++ & (BSP_FBS_RING - 1)];
    return true;
}

/* One measurement per window. */
#define BSP_PM_MAV_N 8
static int faux_air_gain(uint32_t tick, int limite);   /* below, with faux_air_arfcn */
static uint32_t g_tick_courant;
static uint16_t g_pm_mav[BSP_PM_MAV_N], g_pm_mav_der[BSP_PM_MAV_N];
static int g_pm_mav_n, g_pm_mav_der_n;
static uint32_t g_pm_mav_tick;
#define BSP_PM_FIFO_N 16
/* The PM the DSP writes. */
static uint16_t g_pm_der_mav; static int g_pm_der_gain = -999, g_pm_der_ok;                   /* predicted PMs: their windows, delivered later, do not go in the queue */
static int faux_air_arfcn(uint32_t tick, int limite);
static uint16_t g_pm_fifo[BSP_PM_FIFO_N];
static int16_t g_pm_fifo_gain[BSP_PM_FIFO_N];
static uint32_t g_pm_fifo_tick[BSP_PM_FIFO_N];  /* delivery tick: past 3 frames the entry is stale */   /* RX gain of the window (faux_air_gain), -999 unknown */
static uint32_t g_pm_fifo_w, g_pm_fifo_r;
/* Rank of the measurement window in the frame. */
static int pm_rang_fenetre(void)
{
    return g_pm_mav_tick == g_tick_courant ? g_pm_mav_n : 0;
}
static int pm_limite_qbit(int rang)
{
    return rang == 0 ? -1 : 2500;    /* -1: previous frames only */
}
static void bsp_pm_mav_noter(const int16_t *iq, int n, double k_air)
{
    if (g_pm_mav_tick != g_tick_courant) {
        if (g_pm_mav_n > 0) { memcpy(g_pm_mav_der, g_pm_mav, sizeof g_pm_mav); g_pm_mav_der_n = g_pm_mav_n; }
        g_pm_mav_tick = g_tick_courant; g_pm_mav_n = 0;
    }
    if (n <= 0) return;
    int lim = pm_limite_qbit(g_pm_mav_n);      /* rank of this window in the frame (before adding) */
    uint64_t acc = 0;
    for (int i = 0; i < n; i++) { int v = iq[i]; acc += (v < 0) ? (uint32_t)(-v) : (uint32_t)v; }
    uint32_t mav = (uint32_t)(acc / (uint32_t)n * k_air);
    uint16_t m16 = mav > 0xffff ? 0xffff : (uint16_t)mav;
       /* last real burst seen in a measurement window */
    g_pm_der_mav = m16; g_pm_der_gain = faux_air_gain(g_tick_courant, lim); g_pm_der_ok = 1;
    if (g_pm_mav_n < BSP_PM_MAV_N) g_pm_mav[g_pm_mav_n++] = m16;
    /* Event queue. */
    g_pm_fifo_gain[g_pm_fifo_w % BSP_PM_FIFO_N] = (int16_t)faux_air_gain(g_tick_courant, lim);
    g_pm_fifo_tick[g_pm_fifo_w % BSP_PM_FIFO_N] = g_tick_courant;
    g_pm_fifo[g_pm_fifo_w++ % BSP_PM_FIFO_N] = m16;
    if (g_pm_fifo_w - g_pm_fifo_r > BSP_PM_FIFO_N) g_pm_fifo_r = g_pm_fifo_w - BSP_PM_FIFO_N;
}
static uint16_t bsp_apm_de_mav(double mav, int gain_db);
#define AIR_PM_RING 4096u
static struct { uint32_t fn; float k; } g_air_pm[AIR_PM_RING][8];
static double air_pm_k(uint32_t fn, unsigned tn)
{
    const typeof(g_air_pm[0][0]) *e = &g_air_pm[fn % AIR_PM_RING][tn & 7];
    return (e->fn == fn && e->k > 0) ? e->k : 1.0;
}
   /* factor of the last burst delivered to the DSP (calypso_bsp_rx_burst) */
static int faux_air_gain(uint32_t tick, int limite);
uint16_t calypso_bsp_air_dpm(uint16_t val)
{
    return val;
}
static double air_env_dbm(const char *nom, double defaut);
int calypso_bsp_pm_mav_texte(char *buf, size_t n)
{
    int o = snprintf(buf, n, "tick %u:", g_pm_mav_tick);
    for (int k = 0; k < g_pm_mav_n && o < (int)n; k++) o += snprintf(buf + o, n - o, " %u", g_pm_mav[k]);
    if (o < (int)n) o += snprintf(buf + o, n - o, " | before:");
    for (int k = 0; k < g_pm_mav_der_n && o < (int)n; k++) o += snprintf(buf + o, n - o, " %u", g_pm_mav_der[k]);
    if (o < (int)n) o += snprintf(buf + o, n - o, " | last=%u current=%u", bsp_last_mav, g_tick_courant);
    return o;
}
/* did the current frame deliver a real burst (MAV >= 5000) in a measurement window? */
int calypso_bsp_pm_mav_fort(void)
{
    if (g_pm_mav_tick != g_tick_courant) return 0;
    for (int k = 0; k < g_pm_mav_n; k++) if (g_pm_mav[k] >= 5000) return 1;
    return 0;
}
/* the next null PM (pont.c, apm_jamais_nul): the MAV of the oldest unconsumed measurement window */
uint16_t calypso_bsp_rssi_apm_suivante(int *depile_mav)
{
    while (g_pm_fifo_r != g_pm_fifo_w && (uint32_t)(g_tick_courant - g_pm_fifo_tick[g_pm_fifo_r % BSP_PM_FIFO_N]) > 3)
        g_pm_fifo_r++;
    if (g_pm_fifo_r != g_pm_fifo_w) {
        int g = g_pm_fifo_gain[g_pm_fifo_r % BSP_PM_FIFO_N];
        uint16_t m = g_pm_fifo[g_pm_fifo_r++ % BSP_PM_FIFO_N];
        if (depile_mav) *depile_mav = m;
        return bsp_apm_de_mav(m, g);
    }
    if (depile_mav) *depile_mav = -1;
    return calypso_bsp_rssi_apm();
}
uint16_t calypso_bsp_rssi_apm_k(int k)
{
    if (g_pm_mav_tick == g_tick_courant && k < g_pm_mav_n) return bsp_apm_de_mav(g_pm_mav[k], -999);
    if (g_pm_mav_tick != g_tick_courant || g_pm_mav_n == 0) {
        if (k < g_pm_mav_der_n) return bsp_apm_de_mav(g_pm_mav_der[k], -999);
    }
    return calypso_bsp_rssi_apm();
}

uint16_t calypso_bsp_rssi_apm(void)
{
    if (g_pm_der_ok) return bsp_apm_de_mav((double)g_pm_der_mav, g_pm_der_gain);
    return bsp_apm_de_mav((double)bsp_last_mav, -999);
}

static uint16_t bsp_apm_de_mav(double mav, int gain_db)
{
    static double mav_ref = 20929.0, rf_ref = -60.0;
    static int init;
    if (!init) {
        init = 1;
        if (mav_ref < 1.0) {
            mav_ref = 1.0;
        }
    }
    if (mav < 1.0) {
        mav = 1.0;
    }
    double rf = 20.0 * log10(mav / mav_ref) + rf_ref;
    if (rf < -100.0) {
        rf = -100.0;   /* floor: track a weak signal without rejecting the cell */
    }
    if (rf > -30.0) {
        rf = -30.0;
    }
    int rfi = (int)(rf >= 0 ? rf + 0.5 : rf - 0.5);
    if (gain_db > -999) {
        /* same formula as calypso_trf6151_apm_for_rf, with the gain the L1 programmed for the
         * window */
        int bb = rfi + gain_db, apm;
        if (bb < 0) bb = 0;
        apm = bb * 64;
        if (apm < 64) apm = 64;
        if (apm > 0xFFFF) apm = 0xFFFF;
        return (uint16_t)apm;
    }
    return calypso_trf6151_apm_for_rf(rfi);
}

#define BSP_NUM_TN     8                 /* one queue per timeslot */
#define BSP_QUEUE_LEN  8192              /* lookahead depth per TN */
/* Match window: the real BSP captures samples around BDLENA, so an exact FN match is a QEMU
 * artefact. */
#define BSP_FN_MATCH_WINDOW  64

/* === DARAM write-by-range instrumentation === */
#define BSP_BUCKET_LOW_LO     0x0000
#define BSP_BUCKET_LOW_HI     0x03A3
#define BSP_BUCKET_TARGET_LO  0x3FB0
#define BSP_BUCKET_TARGET_HI  0x3FFF
#define BSP_BUCKET_WRAP_LO    0xFC5D
#define BSP_BUCKET_WRAP_HI    0xFFED
#define BSP_DARAM_WR_LOG_EVERY 1000

/* Size of the I/Q buffer handed to the DSP, in int16 (2 per sample). */
#define BSP_IQ_MAX_I16   384   /* 192 I/Q samples; SB asks for 190 */

typedef struct {
    int16_t  iq[BSP_IQ_MAX_I16];
    int      n;        /* number of int16 values */
    uint32_t fn;
    bool     valid;
} BspBurstSlot;

typedef struct {
    BspBurstSlot  slot[BSP_QUEUE_LEN];
} BspBurstQueue;

static struct {
    C54xState *dsp;
    uint16_t   daram_addr;
    uint16_t   daram_len;
    uint64_t   bursts_seen;
    uint64_t   bursts_written;
    uint64_t   bursts_dropped_no_window;
    uint64_t   bursts_dropped_queue_full;
    uint64_t   bursts_dropped_stale;
    uint8_t    inject_canary;
    uint8_t    bypass_bdlena;
    int        trxd_fd;            /* UDP socket for TRXDv0 DL bursts */
    struct sockaddr_in trxd_peer;  /* BTS address (for UL replies) */
    bool       trxd_peer_valid;
    uint8_t    last_att;           /* last DL attenuation byte */

    /* FN-indexed queue per TN */
    BspBurstQueue  q[BSP_NUM_TN];

    uint64_t   wr_low;
    uint64_t   wr_target;
    uint64_t   wr_wrap;
    uint64_t   wr_other;
    uint64_t   wr_total;
    uint64_t   wr_last_logged;

    /* Drain timer: decouples BSP->DSP DMA delivery from tdma_tick, which can be slow under
     * icount=auto. */
    QEMUTimer *drain_timer;
} bsp;

#define BSP_DRAIN_PERIOD_MS  5

typedef struct ReplayBurst {
    uint32_t fn;
    uint8_t  tn;
    uint16_t n;
    int16_t  iq[BSP_IQ_MAX_I16];
} ReplayBurst;

static ReplayBurst *replay_bursts = NULL;
static size_t       replay_count  = 0;
static size_t       replay_idx    = 0;
static QEMUTimer   *replay_timer  = NULL;
#define BSP_REPLAY_PERIOD_NS  (576ULL * 1000ULL)  /* 576us per TN slot */
/* Nanosecond period, to pair with timer_new_ns / qemu_clock_get_ns. */
#define BSP_DRAIN_PERIOD_NS  (BSP_DRAIN_PERIOD_MS * 1000000ULL)

/* Bump the bucket matching `addr`, then emit a stats line periodically. */
static inline void bsp_daram_wr_bucket(uint16_t addr)
{
    bsp.wr_total++;
    /* The target zone follows the runtime daram_addr, i.e. */
    uint16_t tgt_lo = bsp.daram_addr;
    uint16_t tgt_hi = bsp.daram_addr ? (uint16_t)(bsp.daram_addr + bsp.daram_len - 1) : 0;
    if (addr <= BSP_BUCKET_LOW_HI) {
        bsp.wr_low++;
    } else if (tgt_lo && addr >= tgt_lo && addr <= tgt_hi) {
        bsp.wr_target++;
    } else if (addr >= BSP_BUCKET_WRAP_LO && addr <= BSP_BUCKET_WRAP_HI) {
        bsp.wr_wrap++;
    } else {
        bsp.wr_other++;
    }
    if (bsp.wr_total - bsp.wr_last_logged >= BSP_DARAM_WR_LOG_EVERY) {
        bsp.wr_last_logged = bsp.wr_total;
    }
}

/* Signed hyperframe distance (entry_fn - reference_fn) in (-H/2, H/2]. */
static int32_t bsp_fn_delta(uint32_t entry_fn, uint32_t ref_fn)
{
    int32_t d = (int32_t)entry_fn - (int32_t)ref_fn;
    if (d > (int32_t)(GSM_HYPERFRAME / 2))       d -= GSM_HYPERFRAME;
    else if (d <= -(int32_t)(GSM_HYPERFRAME / 2)) d += GSM_HYPERFRAME;
    return d;
}

/* Enqueue a burst into queue[tn]. */
static void bsp_enqueue(uint8_t tn, uint32_t fn, const int16_t *iq, int n)
{
    if (tn >= BSP_NUM_TN) return;
    BspBurstQueue *qq = &bsp.q[tn];

    int free_idx = -1;
    int oldest_idx = 0;
    int32_t oldest_delta = INT32_MAX;

    for (int i = 0; i < BSP_QUEUE_LEN; i++) {
        BspBurstSlot *s = &qq->slot[i];
        if (s->valid && s->fn == fn) {
            memcpy(s->iq, iq, n * sizeof(int16_t));
            s->n = n;
            return;
        }
        if (!s->valid) {
            if (free_idx < 0) free_idx = i;
        } else {
            int32_t d = bsp_fn_delta(s->fn, fn);
            if (d < oldest_delta) { oldest_delta = d; oldest_idx = i; }
        }
    }

    int idx;
    if (free_idx >= 0) {
        idx = free_idx;
    } else {
        idx = oldest_idx;
        bsp.bursts_dropped_queue_full++;
    }
    BspBurstSlot *s = &qq->slot[idx];
    memcpy(s->iq, iq, n * sizeof(int16_t));
    s->n = n;
    s->fn = fn;
    s->valid = true;
}

static BspBurstSlot *bsp_take_for_fn(uint8_t tn, uint32_t current_fn)
{
    if (tn >= BSP_NUM_TN) return NULL;
    BspBurstQueue *qq = &bsp.q[tn];
    BspBurstSlot *match = NULL;
    int32_t best_abs = INT32_MAX;
    /* FN-PROBE: track the NEAREST burst, ignoring the window, to expose the burst_fn vs
     * dispatcher_fn offset and drift even when everything is stale. */
    uint32_t near_fn = 0; int32_t near_d = 0; int32_t near_ad = INT32_MAX; int n_valid = 0;

    for (int i = 0; i < BSP_QUEUE_LEN; i++) {
        BspBurstSlot *s = &qq->slot[i];
        if (!s->valid) continue;
        int32_t d = bsp_fn_delta(s->fn, current_fn);
        int32_t ad = d < 0 ? -d : d;
        n_valid++;
        if (ad < near_ad) { near_ad = ad; near_d = d; near_fn = s->fn; }
        if (d < -BSP_FN_MATCH_WINDOW) {
            s->valid = false;
            bsp.bursts_dropped_stale++;
        } else if (ad <= BSP_FN_MATCH_WINDOW && ad < best_abs) {
            match = s;
            best_abs = ad;
        }
    }
    /* Periodic stale ratio summary: a runaway ratio (e.g. */
    return match;
}

/* TPU-RX-WIRE (RANK2): take the NEAREST valid buffered burst for a TN, ignoring the FN-match
 * window. */
static BspBurstSlot *bsp_take_nearest(uint8_t tn, uint32_t current_fn)
{
    if (tn >= BSP_NUM_TN) return NULL;
    BspBurstQueue *qq = &bsp.q[tn];
    BspBurstSlot *best = NULL;
    int32_t best_abs = INT32_MAX;
    for (int i = 0; i < BSP_QUEUE_LEN; i++) {
        BspBurstSlot *s = &qq->slot[i];
        if (!s->valid) continue;
        int32_t d = bsp_fn_delta(s->fn, current_fn);
        int32_t ad = d < 0 ? -d : d;
        if (ad < best_abs) { best = s; best_abs = ad; }
    }
    return best;
}

static uint16_t parse_uint_env(const char *name, uint16_t def)
{
    const char *v = calypso_getenv(name);
    if (!v || !*v) return def;
    /* Auto-detect hex even without a 0x prefix: any non-decimal hex digit (a-f / A-F) forces base
     * 16. */
    int base = 0;
    for (const char *p = v; *p; p++) {
        if ((*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F')) {
            base = 16;
            break;
        }
    }
    return (uint16_t)strtoul(v, NULL, base);
}

uint16_t calypso_bsp_get_daram_addr(void) { return bsp.daram_addr; }
uint32_t calypso_bsp_get_last_fn(void) { return calypso_daram_last_fn; }
uint16_t calypso_bsp_get_daram_len(void)  { return bsp.daram_len; }

#define BSP_VERIF_HIST 4
static struct {
    int16_t  iq[BSP_IQ_MAX_I16];
    int      n;
    uint16_t addr;
    uint32_t fn;
    uint16_t page;
} bsp_verif_h[BSP_VERIF_HIST];
static unsigned bsp_verif_pos;   /* next slot to write */
static int      bsp_verif_plein; /* how many slots hold a burst */

/* d_dsp_page of the burst the last compare() matched. */
static uint16_t bsp_verif_last_page;
uint16_t calypso_bsp_verif_last_page(void) { return bsp_verif_last_page; }

/* Compare DARAM against each recorded burst and return the best match. */
int calypso_bsp_verif_compare(uint32_t *fn, uint16_t *addr, int *n, int *age)
{
    if (!bsp_verif_plein || !bsp.dsp) return -1;
    int best = -1, best_age = -1;
    for (int a = 0; a < bsp_verif_plein; a++) {
        unsigned i = (bsp_verif_pos + BSP_VERIF_HIST - 1 - (unsigned)a) % BSP_VERIF_HIST;
        int ident = 0;
        for (int k = 0; k < bsp_verif_h[i].n; k++)
            if ((int16_t)bsp.dsp->data[(bsp_verif_h[i].addr + k) & 0x3fff]
                == bsp_verif_h[i].iq[k]) ident++;
        if (ident > best) { best = ident; best_age = a; }
    }
    unsigned b = (bsp_verif_pos + BSP_VERIF_HIST - 1 - (unsigned)best_age) % BSP_VERIF_HIST;
    bsp_verif_last_page = bsp_verif_h[b].page;
    if (fn)   *fn   = bsp_verif_h[b].fn;
    if (addr) *addr = bsp_verif_h[b].addr;
    if (n)    *n    = bsp_verif_h[b].n;
    if (age)  *age  = best_age;
    return best;
}
uint8_t  calypso_bsp_get_last_att(void)   { return bsp.last_att; }

/* ---- UDP TRXDv0 DL receive callback ---- */

#define BSP_TS0_RING (1u << 18)
#define BSP_FN_MAX   2715648u
static struct { uint32_t fn; uint8_t bits[148]; uint8_t valid, joue; } *g_ts0;
static uint32_t g_ts0_next; static int g_ts0_any;

/* Live settings (calypso_bsp.h). */
int calypso_reglage(const char *nom, int defaut)
{
    static char texte[4096]; static struct timespec mtime; static unsigned n_appels;
    if (n_appels++ % 50 == 0) {
        struct stat st;
        if (stat("/dev/shm/calypso_reglages", &st) == 0) {
            if (st.st_mtim.tv_sec != mtime.tv_sec || st.st_mtim.tv_nsec != mtime.tv_nsec) {
                FILE *f = fopen("/dev/shm/calypso_reglages", "r");
                if (f) {
                    size_t n = fread(texte, 1, sizeof texte - 1, f); texte[n] = 0; fclose(f);
                    mtime = st.st_mtim;
                }
            }
        } else texte[0] = 0;
    }
    size_t l = strlen(nom);
    for (const char *p = texte; (p = strstr(p, nom)); p += l)
        if ((p == texte || p[-1] == '\n' || p[-1] == ' ') && p[l] == '=') return atoi(p + l + 1);
    const char *e = calypso_getenv(nom);
    return (e && *e) ? atoi(e) : defaut;
}
static int64_t g_ts0_offset = INT64_MIN;
/* Mobile FN: fn - tick of the last SCH delivered in a REAL SB window, i.e. */
static int64_t g_off_mobile = INT64_MIN;
static int g_off_rac_vu;
int calypso_bsp_fn_mobile_du_tick(uint32_t tick, uint32_t *fn)
{
    if (g_off_mobile == INT64_MIN) return 0;
    int64_t w = ((int64_t)tick + g_off_mobile) % (int64_t)BSP_FN_MAX;
    if (w < 0) w += BSP_FN_MAX;
    *fn = (uint32_t)w;
    return 1;
}
    /* last frame where a_a5fn gave the mobile fn */
void calypso_bsp_off_mobile_a5fn(uint32_t tick, uint32_t fn)
{
    if (g_off_mobile != INT64_MIN) return;
    int64_t off = (int64_t)fn - (int64_t)tick;
    if (off != g_off_mobile) {
        g_off_mobile = off;
    }
}
/* Mobile FN through d_fn. */
void calypso_bsp_dfn_observe(uint32_t tick, uint16_t dfn, uint16_t task_d)
{
    static int on = -1, k = 0, d_prec = 99, n_meme; static unsigned n_log;
    if (on < 0) { const char *e =NULL; on = !(e && *e == '0');
                  e =NULL; k =0; }
    if (!on || dfn == 0 || !(task_d & 0x7fff) || g_ts0_offset == INT64_MIN) return;
    unsigned f104 = (unsigned)(dfn >> 8);
    if (f104 >= 104) return;
    int64_t w = ((int64_t)tick + 1 + g_ts0_offset) % (int64_t)BSP_FN_MAX; if (w < 0) w += BSP_FN_MAX;
    int d = ((int)f104 + k - (int)(w % 104) + 2 * 104) % 104;
    if (d >= 52) d -= 104;
    if (n_log < 60 || (d && n_log % 50 == 0)) {
        n_log++;
    } else n_log++;
    if (d == 0 || d < -6 || d > 6) { d_prec = 99; n_meme = 0; return; }
    n_meme = (d == d_prec) ? n_meme + 1 : 1; d_prec = d;
    if (n_meme < 3) return;
    g_ts0_offset = (g_ts0_offset + d + BSP_FN_MAX) % BSP_FN_MAX;
    if (g_off_mobile != INT64_MIN) g_off_mobile += d;
    d_prec = 99; n_meme = 0;
}
void calypso_bsp_off_mobile_rac(uint32_t tick, uint32_t fn42432)
{
    int64_t ref = g_off_mobile != INT64_MIN ? g_off_mobile : (g_ts0_offset != INT64_MIN ? g_ts0_offset : 0);
    int64_t m = ((int64_t)fn42432 - (int64_t)(tick % 42432u)) % 42432; if (m < 0) m += 42432;
    int64_t d = (m - (ref % 42432 + 42432) % 42432) % 42432; if (d < 0) d += 42432; if (d > 21216) d -= 42432;
    int64_t off = ref + d;
      g_off_rac_vu = 1;
    if (off != g_off_mobile) {
        g_off_mobile = off;
    }
    /* Optionally let the delivery offset follow RA_C (gap <= 6 only). */
}
static int g_dedie_ti;
extern unsigned long calypso_bsp_routeur_bilan(char *buf, size_t n);
static unsigned g_dedie_entrees;   /* entries into TI dedicated mode (pont.c: did a RACH succeed?) */
unsigned calypso_bsp_dedie_entrees(void) { return g_dedie_entrees; }
void calypso_bsp_set_dedie_ti(int actif)
{
    if (actif && !g_dedie_ti) g_dedie_entrees++;
    char b[160] = "";
    if (actif != g_dedie_ti) {
        if (!actif) calypso_bsp_routeur_bilan(b, sizeof b);
    }
    g_dedie_ti = actif;
}
#include "hw/arm/calypso/calypso_rf_arfcn.h"
#include <sys/mman.h>
#include <fcntl.h>
/* ARFCN of the window of the tick: last programming done before `limite` qbits in frame tick. */
static int faux_air_arfcn(uint32_t tick, int limite)
{
    static const CalypsoRfArfcnShm *m;
    static uint32_t essai;
    if (!m) {
        if (essai++ % 216) return -1;              /* QEMU creates the file on its first write */
        int fd = open(CALYPSO_RF_ARFCN_SHM, O_RDONLY);
        if (fd < 0) return -1;
        void *p = mmap(NULL, sizeof *m, PROT_READ, MAP_SHARED, fd, 0);
        close(fd);
        if (p == MAP_FAILED) return -1;
        m = p;
    }
    if (m->magic != CALYPSO_RF_ARFCN_MAGIC) return -1;
    uint32_t w = __atomic_load_n(&m->widx, __ATOMIC_ACQUIRE);
    uint32_t n = w < CALYPSO_RF_ARFCN_N ? w : CALYPSO_RF_ARFCN_N - 4;   /* the oldest may be overwritten */
    for (uint32_t k = 1; k <= n; k++) {
        const CalypsoRfProg *e = &m->e[(w - k) % CALYPSO_RF_ARFCN_N];
        /* arfcn -1 = PWR write at the start of the frame (qbit 323/671, 0x003a: mode change, not a
         * tuning) decoded with a PLL of another band. */
        if (e->arfcn < 0) continue;
        int32_t d = (int32_t)(e->fn - tick);
        if (d < 0 || (d == 0 && e->qbit <= limite)) return e->arfcn;
    }
    return -1;
}
/* RX gain programmed for the window of the tick (same lookup as faux_air_arfcn), -999 if unknown */
static int faux_air_gain(uint32_t tick, int limite)
{
    static const CalypsoRfArfcnShm *m;
    static uint32_t essai;
    if (!m) {
        if (essai++ % 216) return -999;
        int fd = open(CALYPSO_RF_ARFCN_SHM, O_RDONLY);
        if (fd < 0) return -999;
        void *p = mmap(NULL, sizeof *m, PROT_READ, MAP_SHARED, fd, 0);
        close(fd);
        if (p == MAP_FAILED) return -999;
        m = p;
    }
    if (m->magic != CALYPSO_RF_ARFCN_MAGIC) return -999;
    uint32_t w = __atomic_load_n(&m->widx, __ATOMIC_ACQUIRE);
    uint32_t n = w < CALYPSO_RF_ARFCN_N ? w : CALYPSO_RF_ARFCN_N - 4;
    int recent = -999;
    for (uint32_t k = 1; k <= n; k++) {
        const CalypsoRfProg *e = &m->e[(w - k) % CALYPSO_RF_ARFCN_N];
        /* Realistic air: the last RECEIVE tuning (not the transmit one) is the fallback. */
        if (recent == -999 && !((uint16_t)e->reserve & (1u << 14))) recent = e->gain_db;
        int32_t d = (int32_t)(e->fn - tick);
        if (d < 0 || (d == 0 && e->qbit <= limite)) return e->gain_db;
    }
    return(-999);
}
static void faux_air_bruit(int16_t *iq, int n_ech)
{
static uint32_t x = 0x12345678u;
    for (int k = 0; k < 2 * n_ech; k++) {
        double u = 0;
        for (int j = 0; j < 4; j++) { x = x * 1664525u + 1013904223u; u += (double)(x >> 8) / 16777216.0; }
        iq[k] = (int16_t)lrint((u - 2.0) * 1.732 *200.0);   /* sum of 4 uniforms ~ gaussian */
    }
}
static double air_env_dbm(const char *nom, double defaut)
{
    const char *e = calypso_getenv(nom);
    return (e && *e) ? atof(e) : defaut;
}
/* tuning of the window: like faux_air_arfcn, but skipping the TRANSMIT tunings and keeping the
 * receptions on an uplink frequency. */
static int air_accord(uint32_t tick, int limite, int *arfcn, int *ul, int *qbit)
{
    static const CalypsoRfArfcnShm *m;
    static uint32_t essai;
    if (!m) {
        if (essai++ % 216) return 0;
        int fd = open(CALYPSO_RF_ARFCN_SHM, O_RDONLY);
        if (fd < 0) return 0;
        void *p = mmap(NULL, sizeof *m, PROT_READ, MAP_SHARED, fd, 0);
        close(fd);
        if (p == MAP_FAILED) return 0;
        m = p;
    }
    if (m->magic != CALYPSO_RF_ARFCN_MAGIC) return 0;
    uint32_t w = __atomic_load_n(&m->widx, __ATOMIC_ACQUIRE);
    uint32_t n = w < CALYPSO_RF_ARFCN_N ? w : CALYPSO_RF_ARFCN_N - 4;
    /* Fallback on the most recent tuning. */
    int r_arfcn = -1, r_ul = 0, r_qbit = -1;
    for (uint32_t k = 1; k <= n; k++) {
        const CalypsoRfProg *e = &m->e[(w - k) % CALYPSO_RF_ARFCN_N];
        uint16_t f = (uint16_t)e->reserve;
        if (f & (1u << 14)) continue;                              /* transmit tuning */
        int a_ul = (f & (1u << 15)) && (f & (1u << 13));
        int a = a_ul ? (int)(f & 0x7ff) : e->arfcn;
        if (a < 0) continue;
        if (r_arfcn < 0) { r_arfcn = a; r_ul = a_ul; r_qbit = e->qbit; }
        int32_t d = (int32_t)(e->fn - tick);
        if (!(d < 0 || (d == 0 && e->qbit <= limite))) continue;
        *arfcn = a; *ul = a_ul; *qbit = e->qbit; return 1;
    }
    if (r_arfcn >= 0) { *arfcn = r_arfcn; *ul = r_ul; *qbit = r_qbit; return 1; }
    return 0;
}
/* the uplink copied by the bridge, per frame and per TN (BTS) */
#define AIR_UL_RING (1u << 12)
static struct { uint32_t fn; uint8_t bits[8][148]; uint8_t presents; } *g_air_ul;
static struct { uint32_t fn; int valide; } g_air_ul_der[8];   /* last uplink fn received per TN */
static void air_ul_stocker(uint32_t fn, unsigned tn, const uint8_t *bits)
{
    if (!g_air_ul && !(g_air_ul = calloc(AIR_UL_RING, sizeof *g_air_ul))) return;
    unsigned i = fn % AIR_UL_RING;
    if (g_air_ul[i].fn != fn) { g_air_ul[i].fn = fn; g_air_ul[i].presents = 0; }
    memcpy(g_air_ul[i].bits[tn & 7], bits, 148);
    g_air_ul[i].presents |= (uint8_t)(1u << (tn & 7));
    g_air_ul_der[tn & 7].fn = fn; g_air_ul_der[tn & 7].valide = 1;
}
/* The LAST uplink burst of the slot, if it is less than two multiframes (102 frames) away from the
 * played frame. */
static const uint8_t *air_ul_bits(uint32_t fn, unsigned tn)
{
    if (!g_air_ul || !g_air_ul_der[tn & 7].valide) return NULL;
    uint32_t f = g_air_ul_der[tn & 7].fn;
    int32_t d = (int32_t)(fn - f);
    if (d < -102 || d > 102) return NULL;
    unsigned i = f % AIR_UL_RING;
    return (g_air_ul[i].fn == f && (g_air_ul[i].presents & (1u << (tn & 7)))) ? g_air_ul[i].bits[tn & 7] : NULL;
}
static void air_bruit(int16_t *iq, int n_ech)
{
    static double sigma = -1; static uint32_t x = 0x9e3779b9u;
    if (sigma < 0) sigma =30000.0 * pow(10.0, -3.5);
    for (int k = 0; k < 2 * n_ech; k++) {
        double u = 0;
        for (int j = 0; j < 4; j++) { x = x * 1664525u + 1013904223u; u += (double)(x >> 8) / 16777216.0; }
        iq[k] = (int16_t)lrint((u - 2.0) * 1.732 * sigma);
    }
}
/* scales samples modulated at 30000 (sb_moduler) to the amplitude chosen by the realistic air */
static void air_echelle(int16_t *iq, int n_ech, int amp)
{
    if (amp == 30000) return;
    double k = amp / 30000.0;
    for (int i = 0; i < 2 * n_ech; i++) iq[i] = (int16_t)lrint(iq[i] * k);
}
/* slot of a measurement window, from the qbit of the synthesizer tuning (~200 qbits before the
 * window) */
static unsigned air_pos_fenetre(uint32_t tick)
{
    int a, ul, q;
    if (!air_accord(tick, 5000, &a, &ul, &q) || q < 0) return 0;
    return (unsigned)(((q + 300) / 625) & 7);
}
/* The burst to play in the window (slot `pos` of frame fn) and its amplitude (*amp, already
 * computed for the reference level); NULL = noise. */
static const uint8_t *air_choisir(uint32_t tick, int limite, uint32_t fn, unsigned pos, const uint8_t *dl, int *amp)
{
    return dl;
}
extern uint16_t g_remplissage_ts0[];
static const int16_t *bsp_remplissage(void)
{
    return (const int16_t *)g_remplissage_ts0;
}
static int g_bcch_verrou;
static uint32_t g_bcch_vu_tick;
static int g_trx_cale = 0;
/* Uplink prosthesis (TRX mode). */
static struct { uint32_t fn, tick; uint8_t bits[148]; int valide; } g_trx_ul;
#define BSP_AUTRES_RING (1u << 16)
struct autres_s { uint32_t fn; uint8_t bits[7][148]; uint8_t presents; };
static struct autres_s *g_autres;   /* filled by bsp_autres_stocker (mobile TS1..7), read by the TS1 prosthesis */
/* access burst (05.02 5.2.7): 8 extended tail bits then the 41-bit synchronisation sequence */
static int bsp_ts0_est_rach(const uint8_t *bits)
{
    static const char sync[] = "01001011011111111001100110101010001111000";
    for (int i = 0; i < 41; i++) if ((bits[8 + i] & 1) != (uint8_t)(sync[i] - '0')) return 0;
    return 1;
}
static int trx_ul_compter(const uint16_t *d, const uint8_t *bits)
{
    int j = 0;
    for (int i = 0; i < 116; i++) {
        int pos = i < 57 ? 3 + i : i < 114 ? 88 + (i - 57) : i == 114 ? 87 : 60;
        int sh = (3 - (i & 3)) << 2;
        if (((d[5 + (i >> 2)] >> sh) & 8) == ((bits[pos] & 1) ? 8 : 0)) j++;
    }
    return j;
}
static void trx_ul_ecrire(uint16_t *d, const uint8_t *bits, int *justes)
{
    /* d[] of l1s_bts_resp: toa, pm, -, energy, -, 116 bits as nibbles (bit 3); bit order:
     * burst[3..59], burst[88..144], burst[87], burst[60] */
    int j = 0;
    for (int i = 0; i < 116; i++) {
        int pos = i < 57 ? 3 + i : i < 114 ? 88 + (i - 57) : i == 114 ? 87 : 60;
        int bit = bits[pos] & 1;
        int sh = (3 - (i & 3)) << 2;
        if (((d[5 + (i >> 2)] >> sh) & 8) == (bit ? 8 : 0)) j++;
        d[5 + (i >> 2)] = (uint16_t)((d[5 + (i >> 2)] & ~(0xf << sh)) | ((bit ? 0xf : 0x0) << sh));
    }
    d[0] = 3;                                      /* toa = d[0] - 3 = 0 */
    if (d[3] <= 0x1000) { d[3] = 0x4000; d[1] = 0x1530; d[2] = 0; }
    if (justes) *justes = j;
}
int calypso_bsp_trx_ul_prothese(uint16_t *dspdata, uint32_t tick, int w_page)
{
static unsigned n_ok, n_pages, n_justes, n_ts1;
    if (!g_trx_cale) return 0;
    (void)w_page;
    /* The page is selected by the parity of fn, not by d_dsp_page. */
    static int parite = -1; static unsigned votes[2], votes_nrj[2];
    static int parite_flip, mode_pages = -1; static unsigned n_post, j_post;
    if (mode_pages < 0) {
        mode_pages = 2; parite_flip = 1;
    }
    int fait = 0;
    static unsigned n_pas_valide, n_diff, n_appels;
    n_appels++;
    if (!g_trx_ul.valide) n_pas_valide++;
    else if ((int32_t)(tick - g_trx_ul.tick) != 1) n_diff++;
    /* TS0: the burst played by bsp_ts0_livrer at tick T = tick - 1 */
    if (g_trx_ul.valide && (int32_t)(tick - g_trx_ul.tick) == 1) {
        if (parite < 0) {
            int det = -1, j[2] = { -1, -1 };
            for (int pg = 0; pg < 2; pg++) {
                uint16_t *db = &dspdata[pg ? 0x2200 : 0x2000];
                if (db[16] != 2) continue;
                j[pg] = trx_ul_compter(&db[34 + 32], g_trx_ul.bits);
                if (db[34 + 32 + 3] > 0x1000) det = (det < 0) ? pg : -2;
            }
            if (j[0] >= 0 && j[1] >= 0 && (j[0] - j[1] >= 20 || j[1] - j[0] >= 20))
                votes[(unsigned)((j[1] > j[0]) ^ (g_trx_ul.fn & 1))]++;
            if (det >= 0) votes_nrj[(unsigned)(det ^ (g_trx_ul.fn & 1))]++;
            if (mode_pages != 0) { /* both pages: no decision, only the measurement is kept */ }
            else if (votes[0] + votes[1] >= 4 && votes[0] != votes[1] && 3 * (votes[0] > votes[1] ? votes[1] : votes[0]) <= votes[0] + votes[1]) {
                parite = votes[1] > votes[0];
            } else if (n_ok >= 40 && votes_nrj[0] + votes_nrj[1] >= 6 && votes_nrj[0] != votes_nrj[1]) {
                parite = votes_nrj[1] > votes_nrj[0];
            }
        }
        for (int pg = 0; pg < 2; pg++) {
            if (parite >= 0 && pg != (int)((g_trx_ul.fn + parite) & 1)) continue;
            uint16_t *db = &dspdata[pg ? 0x2200 : 0x2000];
            if (db[16] != 2) continue;                 /* rx[0].cmd: 2 = NB (AB window: left alone) */
            int justes = 0;
            trx_ul_ecrire(&db[34 + 32], g_trx_ul.bits, &justes);
            n_justes += (unsigned)justes; n_pages++; fait = 1;
            if (parite >= 0) { n_post++; j_post += (unsigned)justes; }
        }
        if (parite >= 0 && !parite_flip && n_post >= 64) {
            if (j_post < 70u * n_post) {
                parite ^= 1; parite_flip = 1;
            } else ;
            if (n_post >= 64 && j_post >= 70u * n_post) parite_flip = 1;   /* confirmed: no more flipping */
        }
        if (fait) {
            n_ok++;
        }
        g_trx_ul.valide = 0;
    } else if (g_trx_ul.valide && (int32_t)(tick - g_trx_ul.tick) > 1) g_trx_ul.valide = 0;
    if (g_autres && g_ts0_offset != INT64_MIN) {
        int64_t w = ((int64_t)(tick - 1) + g_ts0_offset) % (int64_t)BSP_FN_MAX; if (w < 0) w += BSP_FN_MAX;
        unsigned i = (unsigned)w % BSP_AUTRES_RING;
        if (g_autres[i].fn == (uint32_t)w && (g_autres[i].presents & 1)) {
            for (int pg = 0; pg < 2; pg++) {
                if (parite >= 0 && pg != (int)(((uint32_t)w + parite) & 1)) continue;
                uint16_t *db = &dspdata[pg ? 0x2200 : 0x2000];
                uint16_t *d = &db[34 + 72];
                memset(d, 0, 40 * sizeof *d);
                trx_ul_ecrire(d, g_autres[i].bits[0], NULL);
                db[16 + 2 * 2] = 2;                    /* rx[2].cmd = NB: the marker read by l1s_bts_resp */
                fait = 1;
            }
            g_autres[i].presents &= (uint8_t)~1u;
            n_ts1++;
        }
    }
    return fait;
}
int calypso_bsp_trx_calage(uint32_t fn_sb, uint32_t tick)
{
    static int actif = -1, delta = -3;   /* -3: BTS_RX_LAG 4 of the patched trx firmware (prim_bts.c); -1 for the original firmware */
    if (actif < 0) {
        const char *e =NULL; actif = (e && *e == '1') ? 1 : 0;
        e =NULL;
    }
    if (!actif) return 0;
    int64_t off = ((int64_t)fn_sb + delta - (int64_t)tick) % (int64_t)BSP_FN_MAX; if (off < 0) off += BSP_FN_MAX;
    if (g_trx_cale && off == g_ts0_offset) return 1;
    static unsigned n;
    if (n++ < 10 || n % 500 == 0)
        ;
    g_ts0_offset = off; g_trx_cale = 1;
    return 1;
}
static uint32_t g_ts0_fn_max;   /* most recent BTS frame stored */
  /* sum of the step-backs, in frames */
static const uint8_t bsp_train_sb[64] = { 1,0,1,1,1,0,0,1,0,1,1,0,0,0,1,0,0,0,0,0,0,1,0,0,0,0,0,0,1,1,1,1, 0,0,1,0,1,1,0,1,0,1,0,0,0,1,0,1,0,1,1,1,0,1,1,0,0,0,0,1,1,0,1,1, };
static int bsp_ts0_est_sb(const uint8_t *b) { for (int k = 0; k < 64; k++) if ((b[42 + k] & 1) != bsp_train_sb[k]) return 0; return 1; }
static int bsp_ts0_est_fcch(const uint8_t *b) { for (int k = 0; k < 148; k++) if (b[k] & 1) return 0; return 1; }
static uint32_t g_tick_courant;        /* (forward definition: the current tick, set by bsp_ts0_service) */
static void bsp_ts0_stocker(uint32_t fn, const uint8_t *bits)
{
    if (!g_ts0) g_ts0 = calloc(BSP_TS0_RING, sizeof *g_ts0);
    if (!g_ts0) return;
    unsigned i = fn % BSP_TS0_RING;
    /* TRX mode: arrival margin of the uplink burst = (tick where it will be played) - (current
     * tick); <= 0: arrived too late, lost. */
    if (g_trx_cale) {
        static long n, n_tard, somme;
        int64_t tj = ((int64_t)fn - g_ts0_offset) % (int64_t)BSP_FN_MAX; if (tj < 0) tj += BSP_FN_MAX;
        int64_t dm = tj - (int64_t)g_tick_courant; if (dm > BSP_FN_MAX / 2) dm -= BSP_FN_MAX; if (dm < -(int64_t)BSP_FN_MAX / 2) dm += BSP_FN_MAX;
        int m = (int)dm;
        n++; somme += m;  if (m <= 0) n_tard++;
    }
    g_ts0[i].fn = fn; memcpy(g_ts0[i].bits, bits, 148); g_ts0[i].valid = 1; g_ts0[i].joue = 0;
    /* The most recent frame received from the BTS. */
    if (!g_ts0_any || (int32_t)(fn - g_ts0_fn_max) > 0) { g_ts0_fn_max = fn; }
    bsp.bursts_seen++;   /* the drain loop of calypso_bsp_service() stops when this does not move */
    if (!g_ts0_any) { g_ts0_any = 1; g_ts0_next = fn; }
}
static int g_bsp_tpu_offset = 0;
static int g_tpu_ref = -1;

/* Timeslot of the current window, 0 if unknown. */
static int bsp_fenetre_tn(void)
{
    if (g_tpu_ref < 0) {
        return 0;
    }
    int d = ((g_bsp_tpu_offset - g_tpu_ref) % 5000 + 5000) % 5000;
    return ((d + 312) / 625) % 8;   /* 625 qbits per timeslot, rounded */
}
/* For montant.c: the timeslot of the TPU's current RX window (-1 if unknown). */
int calypso_bsp_fenetre_tn(void) { return bsp_fenetre_tn(); }

#define BSP_DEDIE_RING (1u << 16)   /* ~5 min of BTS frames: the lock-step DSP drifts by several seconds */
static struct { uint32_t fn; uint8_t bits[148]; uint8_t valid; } *g_dedie;

static void bsp_autres_stocker(uint32_t fn, unsigned tn, const uint8_t *bits)
{
    if (tn < 1 || tn > 7) {
        return;
    }
    if (!g_autres) {
        g_autres = calloc(BSP_AUTRES_RING, sizeof *g_autres);
        if (!g_autres) {
            return;
        }
    }
    unsigned i = fn % BSP_AUTRES_RING;
    if (g_autres[i].fn != fn) {
        g_autres[i].fn = fn;
        g_autres[i].presents = 0;
    }
    memcpy(g_autres[i].bits[tn - 1], bits, 148);
    g_autres[i].presents |= (uint8_t)(1u << (tn - 1));
}

static const uint8_t *bsp_autres_bits(uint32_t fn, unsigned tn)
{
    if (!g_autres || tn < 1 || tn > 7) {
        return NULL;
    }
    unsigned i = fn % BSP_AUTRES_RING;
    if (g_autres[i].fn != fn || !(g_autres[i].presents & (1u << (tn - 1)))) {
        return NULL;
    }
    return g_autres[i].bits[tn - 1];
}
static int g_dedie_tn = -1, g_dedie_ss;
#define BSP_DEDIE_TCH 2
/* PDCH (GPRS): like the TCH, all the frames of the timeslot belong to the connection (blocks
 * B0..B11 of the 52-multiframe, PTCCH, idle). */
#define BSP_DEDIE_PDCH 4
static int g_dedie_genre = 1;
static unsigned long g_dedie_stockes, g_dedie_joues, g_dedie_manques;

#define TCH_ANNEAU 128u   /* >= 79: the SACCH/TH block spans 78 frames (montant.c prothese_sacchth_dl) */
static struct { uint32_t fn; uint8_t bits[148]; int ok; } g_tch_anneau[TCH_ANNEAU];
static uint32_t g_tch_dernier_fn; static int g_tch_dernier_ok;
int calypso_bsp_tch_dernier_fn(uint32_t *fn)
{
    if (!g_tch_dernier_ok || g_dedie_genre != BSP_DEDIE_TCH || g_dedie_tn <= 0) return 0;
    *fn = g_tch_dernier_fn;
    return 1;
}
int calypso_bsp_tch_burst(uint32_t fn, uint8_t bits[148])
{
    unsigned k = fn % TCH_ANNEAU;
    if (!g_tch_anneau[k].ok || g_tch_anneau[k].fn != fn) return 0;
    memcpy(bits, g_tch_anneau[k].bits, 148);
    return 1;
}
/* g_dedie_perdues: the dedicated frames that bsp_ts0_service() skips ENTIRELY, for lack of a BTS
 * burst for the requested frame. */
static unsigned long g_dedie_perdues;

/* Does this BTS frame belong to the mobile's dedicated channel? */
static bool bsp_dedie_trame(uint32_t fn)
{
    if (g_dedie_genre == BSP_DEDIE_TCH || g_dedie_genre == BSP_DEDIE_PDCH) {
        return true;    /* TCH, PDCH: the whole timeslot belongs to the connection */
    }
    /* TI FIRMWARE IN DEDICATED MODE ON AN SDCCH/8: ALL THE FRAMES OF THE TIMESLOT. */
    if (g_dedie_genre == 1 && g_dedie_ti) {
        return true;
    }
    if (g_dedie_genre == 1 && !g_dedie_ti) {
        static int attente = -1;
        if (attente < 0) {                           attente =(calypso_getenv("MS_MAGNETITE") != NULL); }
        if (attente) return false;
    }
    unsigned p51 = fn % 51u;
    unsigned ss = (unsigned)g_dedie_ss & 7u;
    if (p51 >= 4u * ss && p51 <= 4u * ss + 3u) {
        return true;
    }
    unsigned base = 32u + 4u * (ss & 3u);
    if (p51 >= base && p51 <= base + 3u) {
        return ((fn / 51u) % 2u) == (ss < 4u ? 0u : 1u);
    }
    return false;
}

/* State of the dedicated channel, readable without the DSP terminal: /dev/shm/calypso_bsp_dedie,
 * one line rewritten on every notable change. */
static unsigned long g_dedie_replis;
static void bsp_dedie_etat(const char *quoi)
{
    static unsigned long dernier_joues, dernier_stockes, dernier_perdues;
    if (quoi == NULL && g_dedie_joues == dernier_joues &&
        g_dedie_stockes == dernier_stockes && g_dedie_perdues == dernier_perdues) {
        return;
    }
    dernier_joues = g_dedie_joues;
    dernier_stockes = g_dedie_stockes;
    dernier_perdues = g_dedie_perdues;
    FILE *f = fopen("/dev/shm/calypso_bsp_dedie", "w");
    if (!f) {
        return;
    }
    fclose(f);
}

void calypso_bsp_set_dedie(int tn, int genre, int ss)
{
    if (tn <= 0 || tn > 7 || genre == 0xFF) {
        g_dedie_tn = -1;
        bsp_dedie_etat("libere");
        return;
    }
    if (g_dedie_tn != tn) {
        if (!g_dedie) {
            g_dedie = calloc(BSP_DEDIE_RING, sizeof *g_dedie);
        }
        if (g_dedie) {
            memset(g_dedie, 0, BSP_DEDIE_RING * sizeof *g_dedie);
        }
        g_dedie_stockes = g_dedie_joues = g_dedie_manques = g_dedie_replis = g_dedie_perdues = 0;
    }
    g_dedie_tn = tn;
    g_dedie_ss = ss;
    g_dedie_genre = genre;
    bsp_dedie_etat("arme");
    if (genre == BSP_DEDIE_PDCH) {
        return;
    }
    if (genre == BSP_DEDIE_TCH) {
        return;
    }
}

static void bsp_dedie_stocker(uint32_t fn, const uint8_t *bits)
{
    if (!g_dedie) {
        return;
    }
    unsigned i = fn % BSP_DEDIE_RING;
    g_dedie[i].fn = fn;
    memcpy(g_dedie[i].bits, bits, 148);
    g_dedie[i].valid = 1;
    g_dedie_stockes++;
}

/* THE DEDICATED STORE STARTS TOO LATE: FALL BACK ON g_autres. */
static const uint8_t *bsp_dedie_bits(uint32_t fn)
{
    if (g_dedie_tn <= 0) {
        return NULL;
    }
    if (g_dedie) {
        unsigned i = fn % BSP_DEDIE_RING;
        if (g_dedie[i].valid && g_dedie[i].fn == fn) {
            return g_dedie[i].bits;
        }
    }
    const uint8_t *b = bsp_autres_bits(fn, (unsigned)g_dedie_tn);
    if (b) {
        g_dedie_replis++;
    }
    return b;
}

/* THE SCH OUTSIDE A ONE-SHOT WINDOW: SB block waiting for an armed DMA. */
static int16_t  g_sb_attente_iq[2 * 512];
/* THE LAST DEPOSITED SCH, whatever the DMA state at the deposit. */
static struct { uint32_t fn; uint32_t tick; uint8_t bits[148]; int livre_sb; int valide; } g_dernier_sch;
     /* tick up to which EVERY SCH is traced ([sbwin]) */
static uint32_t g_tick_courant;        /* current tick (bsp_ts0_service), to date the redelivery */
/* SCH MODULATION, TUNED IN REPLAY (c54x_exe --rejouer, REJEU_CONTINUER=1, 8000 frames,
 * deterministic). */
static int g_sb_variante = 0;
static void sb_moduler(const uint8_t *bits, int16_t *dst, uint32_t fn)
{
    static double sym = -2, dec = -2, sigma = -2;
    if (sym == -2) {
        const char *e;
        e =NULL;   sym   =1.0;
        e =NULL;   dec   =0.35;
        e =NULL; sigma =3000.0;
    }
    gmsk_moduler(bits, 148, 30000, 0.0, dec, dst);
    if (sym != 0.0) gmsk_elargir(dst, 148, sym);
    if (g_sb_variante == 1) {                       /* forme D : traine causale 0.8, 0.4, normalisee */
        double xi[148], xq[148];
        for (int k = 0; k < 148; k++) { xi[k] = dst[2*k]; xq[k] = dst[2*k+1]; }
        for (int k = 0; k < 148; k++) {
            double yi = xi[k], yq = xq[k];
            if (k >= 1) { yi += 0.8 * xi[k-1]; yq += 0.8 * xq[k-1]; }
            if (k >= 2) { yi += 0.4 * xi[k-2]; yq += 0.4 * xq[k-2]; }
            dst[2*k] = (int16_t)lrint(yi / 2.2); dst[2*k+1] = (int16_t)lrint(yq / 2.2);
        }
    }
    if (sigma > 0) {
        uint32_t seed = fn * 2654435761u + 777u + (g_sb_variante ? 7919u : 0u);
        for (int k = 0; k < 296; k++) {
            seed = seed * 1103515245u + 12345u; double u1 = ((seed >> 8) & 0xffff) / 65536.0 + 1e-6;
            seed = seed * 1103515245u + 12345u; double u2 = ((seed >> 8) & 0xffff) / 65536.0;
            double g = sqrt(-2.0 * log(u1)) * cos(2.0 * M_PI * u2);
            double v = dst[k] + sigma * g;
            if (v > 32767) v = 32767;
            if (v < -32768) v = -32768;
            dst[k] = (int16_t)lrint(v);
        }
    }
}
static int sb_cadrer(const uint8_t *bits, int16_t *iq, int cap_ech, int *marge_out)
{
    if (!calypso_rhea_dma_one_shot()) return 0;
    int total = calypso_rhea_dma_get_len_words() / 2;           /* echantillons de la page one-shot */
    if (total < 190) return 0;                                  /* 151 = fenetre NB : pas pour un SCH */
    if (total > cap_ech) total = cap_ech;
    int marge = 21;
    if (marge > total - 148) marge = total - 148;
    memset(iq, 0, (size_t)(2 * total) * sizeof *iq);
    sb_moduler(bits, iq + 2 * marge, g_dernier_sch.fn);
    *marge_out = marge;
    return total;
}
int calypso_bsp_sb_retenter(void)
{
    if (!g_dernier_sch.valide || g_dernier_sch.livre_sb) return 0;
    if ((int32_t)(g_tick_courant - g_dernier_sch.tick) > 1) {   /* trop vieux : la ROM ne l'attend plus */
        g_dernier_sch.valide = 0;
        return 0;
    }
    if (!calypso_rhea_dma_rx_armed() || !calypso_rhea_dma_one_shot()) return 0;
    int marge = 0;
    int total = sb_cadrer(g_dernier_sch.bits, g_sb_attente_iq, 512, &marge);
    if (!total) return 0;                                       /* armee, mais pas une fenetre SB (PM 64, NB 151) : on attend */
    calypso_rif_flush();
    calypso_bsp_rx_burst(0, g_dernier_sch.fn, g_sb_attente_iq, 2 * total);
    bsp.bursts_written++;
    g_dernier_sch.livre_sb = 1;
    /* The SCH is delivered at this tick: it is the one that sets the ARM-tick offset, exactly like
     * the native delivery in an SB window (bsp_ts0_livrer). */
    int64_t off =(int64_t)g_dernier_sch.fn - (int64_t)g_tick_courant - 0;
    if (!g_off_rac_vu) g_off_mobile = (int64_t)g_dernier_sch.fn - (int64_t)g_tick_courant;   /* what the mobile just learnt */
    if (!g_trx_cale && !g_bcch_verrou) g_ts0_offset = off;
    return 1;
}
/* WINDOW ROUTING IN DEDICATED MODE (TI firmware). */
#define NB_GARDE_N 4
static struct { int valide; uint32_t fn, tick; uint8_t bits[148]; } g_nb_garde[NB_GARDE_N];
static unsigned g_nb_garde_w;
static unsigned long g_nb_relivres, g_nb_expires, g_pm_servies;
static int nb_retenter_on(void)
{
    static int on = -1;
    if (on < 0) {
        on =(calypso_getenv("MS_MAGNETITE") ? 1 : 2);
    }
    return on == 1 || (on == 2 && g_dedie_ti);
}
static int pm_sur_cellule(void);   /* does the measurement target the cell frequency? */
static void nb_garde_poser(uint32_t fn, uint32_t tick, const uint8_t *bits)
{
    unsigned k = g_nb_garde_w++ % NB_GARDE_N;
    if (g_nb_garde[k].valide) g_nb_expires++;
    g_nb_garde[k].fn = fn; g_nb_garde[k].tick = tick; g_nb_garde[k].valide = 1;
    memcpy(g_nb_garde[k].bits, bits, 148);
}
static int nb_amp(uint32_t tick)
{
    static int on = -1; static double ref;
    static unsigned long n, n_ecrete;
    if (on < 0) { const char *e =NULL; on = !(e && *e == '0');
                  e =NULL; ref =148.0; }
    if (!on) return 30000;
    int g = faux_air_gain(tick, 1250);
    if (g == -999) return 30000;
    double a = 30000.0 * pow(10.0, (g - ref) / 20.0);
    if (a > 32000.0) { a = 32000.0; n_ecrete++; }
    if (a < 30.0) a = 30.0;
    n++;
    return (int)a;
}
static void nb_moduler_amp(const uint8_t *bits, int16_t *iq, int marge, int amp)
{
    gmsk_moduler(bits, 148, amp, 0.0, 0.5, iq + 2 * marge);
    gmsk_elargir(iq + 2 * marge, 148,0.3);
}
static void nb_moduler(const uint8_t *bits, int16_t *iq, int marge)
{
    nb_moduler_amp(bits, iq, marge, 30000);
}
static int nb_marge_ti(void)
{
    return 2;
}
static int pm_servir(int nwin)
{
    static int16_t iq[2 * 256];
    const int16_t *src = bsp_remplissage();
    int k_rec = -1;
    for (int k = 0; k < NB_GARDE_N; k++)
        if (g_nb_garde[k].valide && (k_rec < 0 || (int32_t)(g_nb_garde[k].fn - g_nb_garde[k_rec].fn) > 0)) k_rec = k;
    int sur_cell = pm_sur_cellule();
    if (k_rec >= 0 && sur_cell) {
        memset(iq, 0, sizeof iq);
        nb_moduler(g_nb_garde[k_rec].bits, iq, 0);
        src = iq;
    }
    {
        static unsigned long n, n_sans_garde, n_hors;
        n++; if (k_rec < 0) n_sans_garde++; if (!sur_cell) n_hors++;
    }
    calypso_rif_flush();
    calypso_bsp_rx_burst(0, g_depot_fn, src, 2 * (nwin > 148 ? 148 : nwin));
    g_pm_servies++;
    return 1;
}
static int pm_sur_cellule(void)
{
    return 1;
}
static void dma_trace(const char *ou)
{
    return;
}
void calypso_bsp_dma_trace(const char *ou) { dma_trace(ou); }
/* trace of the armings and deposits in TI dedicated mode (calypso_rhea_dma.c [dma-arm], rx_burst
 * [dma-dep]) */
unsigned long calypso_bsp_routeur_bilan(char *buf, size_t n)
{
    snprintf(buf, n, " (router: %lu NB redelivered, %lu expired, %lu measurements served)", g_nb_relivres, g_nb_expires, g_pm_servies);
    return g_nb_relivres;
}
int calypso_bsp_nb_retenter(void)
{
    dma_trace("pump");
    if (!nb_retenter_on()) return 0;
    {
        if (g_dedie_tn > 0 && g_dedie_genre == BSP_DEDIE_TCH) {
            static uint32_t t_pm = 0xffffffffu;
            if (t_pm == g_tick_courant) return 0;
            if (!calypso_rhea_dma_rx_armed() || !calypso_rhea_dma_one_shot()) return 0;
            int nw = calypso_rhea_dma_get_len_words() / 2;
            if (nw <= 0 || nw >= 150) return 0;
            if (bsp.dsp && (bsp.dsp->ifr & (1u << 14))) return 0;
            t_pm = g_tick_courant;
            return pm_servir(nw);
        }
    }
    if (g_dedie_ti) {
        int ng = 0; for (int k = 0; k < NB_GARDE_N; k++) ng += g_nb_garde[k].valide;
    }
    if (!calypso_rhea_dma_rx_armed() || !calypso_rhea_dma_one_shot()) return 0;
    int nwin = calypso_rhea_dma_get_len_words() / 2;
    if (nwin <= 0) return 0;
    if (g_dedie_tn > 0 && g_dedie_genre == BSP_DEDIE_TCH) {
        static uint32_t t_livre = 0xffffffffu;
        if (t_livre == g_tick_courant) return 0;
        if (bsp.dsp && (bsp.dsp->ifr & (1u << 14))) return 0;
        if (nwin >= 150 && nwin < 190) t_livre = g_tick_courant;
    }
    if (nwin < 150) return pm_servir(nwin);
    if (nwin >= 190) return 0;                                  /* SB window: calypso_bsp_sb_retenter */
    /* the NB is armed: the oldest kept burst still fresh (2 ticks) */
    int k_min = -1;
    for (int k = 0; k < NB_GARDE_N; k++) {
        if (!g_nb_garde[k].valide) continue;
        if ((int32_t)(g_tick_courant - g_nb_garde[k].tick) > 2) { g_nb_garde[k].valide = 0; g_nb_expires++; continue; }
        if (k_min < 0 || (int32_t)(g_nb_garde[k].fn - g_nb_garde[k_min].fn) < 0) k_min = k;
    }
    if (k_min < 0) return 0;
    int marge = nb_marge_ti();
    static int16_t iq[2 * 256];
    int total = nwin > marge + 148 ? nwin : marge + 148;
    if (total > 256) total = 256;
    memset(iq, 0, sizeof iq);
    nb_moduler_amp(g_nb_garde[k_min].bits, iq, marge, nb_amp(g_tick_courant));
    calypso_rif_flush();
    calypso_bsp_rx_burst(0, g_nb_garde[k_min].fn, iq, 2 * total);
    bsp.bursts_written++;
    g_nb_garde[k_min].valide = 0;
    g_nb_relivres++;
    return 1;
}
void calypso_bsp_sb_trace(unsigned ticks)
{
}
/* SB_FIN_TRAME: the BCCH reading (p51 2..5) tells where the L1 believes the block is. */
static void bsp_bcch_calage(uint32_t tick, unsigned p, bool nb)
{
    static uint8_t arme[7];
    static int tard, tot;
    /* THE DEDICATED PHASE IS NOT "NO BCCH READ". */
    {   static uint32_t prec;        if ((g_bcch_verrou != 0) && (uint32_t)(tick - prec) > 51u) g_bcch_vu_tick += tick - prec;
        prec = tick;
    }
    if (p >= 1 && p <= 6) {
        arme[p] = nb;
        if (nb) g_bcch_vu_tick = tick;
    }
    if (p == 6) {
        bool bon = arme[2] && arme[3] && arme[4] && arme[5] && !arme[6];
        bool retard = !arme[2] && arme[3] && arme[4] && arme[5] && arme[6];
        bool avance = arme[1] && arme[2] && arme[3] && arme[4] && !arme[5];
        if (retard) { tard++; tot = 0; }
        else if (avance) { tot++; tard = 0; }
        else if (bon) {
            tard = tot = 0;
            g_bcch_verrou = 1;
        }
        if (tard >= 2 || tot >= 2) {
            int d = tard >= 2 ? -1 : +1;
            g_ts0_offset = (g_ts0_offset + d + BSP_FN_MAX) % BSP_FN_MAX;
            if (g_off_mobile != INT64_MIN) g_off_mobile += d;   /* le datage des RACH suit */
            tard = tot = 0;
        }
        memset(arme, 0, sizeof arme);
    }
    if (g_bcch_verrou && (uint32_t)(tick - g_bcch_vu_tick) > 160u) {
        g_bcch_verrou = 0;
    }
}
/* THE SAME ALIGNMENT ON THE CCCH BLOCKS (paging). */
static void bsp_ccch_calage(uint32_t tick, unsigned p, bool nb)
{
    static const unsigned debuts[] = { 6, 12, 16, 22, 26, 32, 36, 42, 46 };
    static int on = -1, prec_p = -1, debut = -1, d_prec = 99, d_n;
    if (on < 0) {on =1; }
    if (!on) return;
    if (nb && debut >= 0 && (int)p == prec_p + 1) { prec_p = (int)p; return; }   /* la serie continue */
    if (debut >= 0 && debut <= 41 && debut % 10 == 1 && prec_p - debut + 1 == 5) debut++;
    if (debut >= 0 && prec_p - debut + 1 >= 4 && !g_bcch_verrou) {               /* une serie vient de finir */
        int d = 99;
        for (unsigned k = 0; k < sizeof debuts / sizeof debuts[0]; k++) {
            int e = debut - (int)debuts[k];
            if (e >= -3 && e <= 3 && (d == 99 || abs(e) < abs(d))) d = e;
        }
        if (d == 0) d_n = 0, d_prec = 0;
        else if (d != 99) {
            d_n = (d == d_prec) ? d_n + 1 : 1; d_prec = d;
            if (d_n >= 2) {
                g_ts0_offset = (g_ts0_offset - d + BSP_FN_MAX) % BSP_FN_MAX;
                if (g_off_mobile != INT64_MIN) g_off_mobile -= d;   /* le datage des RACH suit */
                d_n = 0; d_prec = 99;
            }
        }
    }
    debut = nb ? (int)p : -1;
    prec_p = nb ? (int)p : -1;
}
static void bsp_ts0_livrer(uint32_t tick_fn, unsigned i)
{
    static int16_t iq[2 * 512];
    const uint8_t *bits = g_ts0[i].bits;
    /* For the [ts0] trace: whether the delivered frame belongs to the dedicated channel, and
     * whether its burst does come from that timeslot. */
    bool trame_dediee = false, burst_dedie = false;
    {   /* On the frames of the dedicated channel, its timeslot is what counts. */
        /* Two verdicts: the 45.002 table (channel frames) and what the firmware says (window
         * timeslot). */
        /* WITHOUT AN ARMED CHANNEL, NO FRAME IS "OURS". */
        bool a_nous = g_dedie_tn > 0 && bsp_dedie_trame(g_ts0[i].fn);
        {
            bool selon_tpu = (bsp_fenetre_tn() == g_dedie_tn);
            /* Only where the verdict comes from the 45.002 table. */
            bool toutes = g_dedie_genre == BSP_DEDIE_TCH || g_dedie_genre == BSP_DEDIE_PDCH
                          || (g_dedie_genre == 1 && g_dedie_ti);
            if (g_dedie_tn > 0 && !toutes && selon_tpu != a_nous) {
                static unsigned long n;
                if (++n <= 40 || (n % 200) == 0) {
                    printf("  [BSP] dedicated: MISMATCH fn=%u p51=%u p102=%u: table=%d "
                            "tpu=%d (offset=%d ref=%d, tn_window=%d) [%lu times]\n",
                            g_ts0[i].fn, g_ts0[i].fn % 51u, g_ts0[i].fn % 102u,
                            (int)a_nous, (int)selon_tpu, g_bsp_tpu_offset,
                            g_tpu_ref, bsp_fenetre_tn(), n);
                }
            }
        }
        trame_dediee = a_nous;
        const uint8_t *d = a_nous ? bsp_dedie_bits(g_ts0[i].fn) : NULL;
        if (g_dedie_genre == BSP_DEDIE_TCH && a_nous && (g_ts0[i].fn % 26u) == 12u) {
            static unsigned long n_sacch;
            if (n_sacch++ < 24) {
                int uns = -1;
                if (d) { uns = 0; for (int k = 0; k < 148; k++) uns += (d[k] & 1); }
            }
            static FILE *f_sacch;
            static unsigned n_sacch_bits;
            if (!f_sacch && n_sacch_bits == 0)
                f_sacch = fopen("/dev/shm/calypso_sacch_tf.bin", "wb");
            if (f_sacch && d && n_sacch_bits < 256) {
                uint8_t h[8] = { tick_fn >> 24, tick_fn >> 16, tick_fn >> 8, tick_fn,
                                 g_ts0[i].fn >> 24, g_ts0[i].fn >> 16, g_ts0[i].fn >> 8, g_ts0[i].fn };
                fwrite(h, 1, 8, f_sacch);
                fwrite(d, 1, 148, f_sacch);
                if (++n_sacch_bits == 256) { fclose(f_sacch); f_sacch = NULL; }
            }
        }
        if (g_dedie_genre == BSP_DEDIE_TCH && a_nous && d) {
            static FILE *f_tch;
            static unsigned n_tch;
            static uint32_t tick_prec;
            if (!f_tch || (uint32_t)(tick_fn - tick_prec) > 500u) {   /* nouvel appel */
                if (f_tch) fclose(f_tch);
                f_tch = fopen("/dev/shm/calypso_tch_dl.bin", "wb");
                n_tch = 0;
            }
            tick_prec = tick_fn;
            {   /* for the downlink FACCH prosthesis (montant.c) */
                unsigned k = g_ts0[i].fn % TCH_ANNEAU;
                g_tch_anneau[k].fn = g_ts0[i].fn; memcpy(g_tch_anneau[k].bits, d, 148); g_tch_anneau[k].ok = 1;
                g_tch_dernier_fn = g_ts0[i].fn; g_tch_dernier_ok = 1;
            }
            if (f_tch && n_tch < 20000) {
                uint8_t h[8] = { tick_fn >> 24, tick_fn >> 16, tick_fn >> 8, tick_fn,
                                 g_ts0[i].fn >> 24, g_ts0[i].fn >> 16, g_ts0[i].fn >> 8, g_ts0[i].fn };
                fwrite(h, 1, 8, f_tch);
                fwrite(d, 1, 148, f_tch);
                if ((++n_tch % 64) == 0) ;
            }
        }
        if (d) {
            bits = d;
            burst_dedie = true;
            g_dedie_joues++;
            if (g_dedie_joues <= 40 || g_dedie_joues % 1000 == 0) {
                /* How many 1s in the 148 bits: a filler burst always has the same number, a real
                 * block varies. */
                int uns = 0;
                for (int k = 0; k < 148; k++) uns += (d[k] & 1);
            }
        } else if (a_nous) {
            /* The frame belongs to the channel, but no burst of that timeslot arrived: the block
             * will be incomplete and fail the Fire code. */
            g_dedie_manques++;
        }
        if (a_nous) {
            bsp_dedie_etat(NULL);
        }
    }
    int sb = bsp_ts0_est_sb(bits), fcch = bsp_ts0_est_fcch(bits);
    memset(iq, 0, sizeof iq);
    const bool one_shot = calypso_rhea_dma_one_shot();
    const bool armee = calypso_rhea_dma_rx_armed();
    const int page_prog = calypso_rhea_dma_get_len_words() / 2;   /* ALGTH/2 words = samples per page, ONE_SHOT or not */
    calypso_rif_level();
    int nwin = one_shot ? page_prog : 0;
    int marge = nwin >= 190 ? 21 : nwin >= 150 ?2 : 0;
    bool hors_freq = false;
    /* realistic air: which burst (downlink of this timeslot, uplink of the mobile, or noise) and at
     * which level. */
    int amp_ts0 = (one_shot && nwin >= 150 && nwin < 190) ? nb_amp(tick_fn) : 30000;
    const uint8_t *bits_mod = bits;
    const char *sb_action = "framed like a normal burst";
    if ((sb != 0)) {
        g_dernier_sch.fn = g_ts0[i].fn; g_dernier_sch.tick = tick_fn;
        memcpy(g_dernier_sch.bits, bits, 148);
        g_dernier_sch.livre_sb = (one_shot && nwin >= 190);
        g_dernier_sch.valide = 1;
        if (!armee) sb_action = "DMA NOT ARMED (the RIF drops): SCH stored for the SB window";
        else if (!(one_shot && nwin >= 190)) sb_action = "other window (PM/NB/continuous): SCH stored for the SB window";
    }
    if (g_trx_cale && !sb && !fcch && !bsp_ts0_est_rach(bits)) {
        g_trx_ul.fn = g_ts0[i].fn; g_trx_ul.tick = tick_fn; memcpy(g_trx_ul.bits, bits, 148); g_trx_ul.valide = 1;
    }
    dma_trace("deposit");
    bool devie = false;
    /* NEVER IN CONTINUOUS DMA (FB search). */
    const bool continue_fb = armee && !one_shot;
    if (!sb && !fcch && !hors_freq && !continue_fb && nb_retenter_on() && !(one_shot && nwin >= 150 && nwin < 190)) {
        nb_garde_poser(g_ts0[i].fn, tick_fn, bits);
        if (one_shot && nwin > 0 && nwin < 150) pm_servir(nwin);
        devie = true;
    }
    if (hors_freq) { faux_air_bruit(iq + 2 * marge, 148); }
    else if (sb) {
        sb_moduler(bits, iq + 2 * marge, g_ts0[i].fn);
           /* same level as the cell */
    }
    else    gmsk_moduler(bits_mod, 148, amp_ts0, 0.0, 0.5, iq + 2 * marge);
    if (!sb && !fcch && !hors_freq) {
        gmsk_elargir(iq + 2 * marge, 148,0.3);
    }
    int total = marge > 0 ? (nwin > marge + 148 ? nwin : marge + 148) : 148;
    if (total > 256) total = 256;
    if (sb) {
        /* PROBE: does the SB land in a REAL SB window? */
        if (one_shot && nwin >= 190) sb_action = "SB WINDOW (one-shot)";
        /* All the SCHs of the first 200, then 1 in 10: it must be visible on every resync. */
    }
    if (sb && one_shot && nwin >= 190) {
        int64_t off =(int64_t)g_ts0[i].fn - (int64_t)tick_fn - 0;
        if (!g_off_rac_vu) g_off_mobile = (int64_t)g_ts0[i].fn - (int64_t)tick_fn;   /* voir sb_retenter */
        if (!g_trx_cale && !g_bcch_verrou) g_ts0_offset = off;
    }
    {      static unsigned nl, nd;
      bool trace =(nl < 20 || nl % 5000 == 0);
      nl++;
      if (trame_dediee && nd < 300) { trace = true; nd++; }
      { static unsigned nbcch;
        const unsigned p = g_ts0[i].fn % 51u;
        if (p >= 2 && p <= 5 && nbcch < 400) { trace = true; nbcch++; } }
       }
    g_ts0[i].joue = 1;
    if (devie) return;                       /* garde / remplissage faits ci-dessus */
    calypso_bsp_rx_burst(0, g_ts0[i].fn, iq, 2 * total);
    bsp.bursts_written++;
    if (!one_shot) {
        extern uint16_t g_remplissage_ts0[];   /* forward: defined below (filler, zeros by default) */
        static int16_t iq_autre[2 * 148];
        for (int tn = 1; tn < 8; tn++) {
            const uint8_t *b = bsp_autres_bits(g_ts0[i].fn, (unsigned)tn);
            int amp_autre = 30000;
            if (!b) {
                calypso_bsp_rx_burst((uint8_t)tn, g_ts0[i].fn, bsp_remplissage(), 2 * 148);
                continue;
            }
            memset(iq_autre, 0, sizeof iq_autre);
            gmsk_moduler(b, 148, amp_autre, 0.0, 0.5, iq_autre);
            /* same widening as the normal bursts of TS0 */
            gmsk_elargir(iq_autre, 148,0.3);
            calypso_bsp_rx_burst((uint8_t)tn, g_ts0[i].fn, iq_autre, 2 * 148);
        }
    }
}
#define SHM_HORLOGE "/dev/shm/calypso_horloge"
/* BTS frame of a tick, from the alignment of the TS0 stream (SB, then BCCH lock): the frame the
 * phone's L1 believes it lives in at this tick. */
int calypso_bsp_fn_bts_du_tick(uint32_t tick, uint32_t *fn_bts)
{
    if (g_ts0_offset == INT64_MIN) return 0;
    int64_t w = ((int64_t)tick + g_ts0_offset) % (int64_t)BSP_FN_MAX;
    if (w < 0) w += BSP_FN_MAX;
    *fn_bts = (uint32_t)w;
    return 1;
}
static void bsp_horloge_publier(uint32_t fn_bts, uint32_t tick_fn, int cale)
{
    static int actif = -1, fd = -1;
    static uint32_t seq;
    if (actif < 0) {
        const char *e = calypso_getenv("CALYPSO_BSP_HORLOGE");
        actif = (e && *e == '0') ? 0 : 1;
    }
    if (!actif) {
        return;
    }
    if (fd < 0) {
        fd = open(SHM_HORLOGE, O_CREAT | O_WRONLY, 0644);
        if (fd < 0) {
            actif = 0;
            return;
        }
    }
    if (++seq == 0) {
        seq = 1;            /* 0 veut dire « rien de publie » cote lecteur */
    }
    uint32_t rec[4] = { seq, (uint32_t)cale, fn_bts, tick_fn };
    if (pwrite(fd, rec, sizeof rec, 0) != (ssize_t)sizeof rec) {
        /* nothing to do: the free clock takes over on the bridge side */
    }
}

static struct { int actif; uint32_t fn_sch; uint32_t tick; uint16_t a0[2]; unsigned n, ok, ko; } g_sc;
static int sb_double_on(void)
{
    static int on = -1;
    /* ...BUT ON DURING THE FIRST SYNCHRONISATION (no value: 2). */
    if (on < 0) {                  on =(calypso_getenv("MS_MAGNETITE") ? 0 : 2);
                   }
    return on == 1 || (on == 2 && !g_bcch_verrou);
}
/* a_sch[0..4] of R page pg: words (0x50|0x78 + 0x1E)/2 of the API RAM (calypso_api.h) */
static const uint16_t *sc_a_sch(int pg)
{
    if (!bsp.dsp || !bsp.dsp->api_ram) return NULL;
    return &bsp.dsp->api_ram[((pg ? 0x78u : 0x50u) + 0x1Eu) / 2];
}
static int sc_rom_a_decode(void)
{
    for (int pg = 0; pg < 2; pg++) {
        const uint16_t *a = sc_a_sch(pg);
        if (!a || a[0] == g_sc.a0[pg]) continue;
        if ((a[0] & 0x8100) != 0x8000) continue;               /* B_BLUD sans B_SCH_CRC */
        uint32_t sb = (uint32_t)a[3] | ((uint32_t)a[4] << 16);
        unsigned t2 = (sb >> 18) & 0x1f, t3p = ((sb >> 24) & 1) | ((sb >> 15) & 6);
        if (t2 <= 25 && t3p <= 4) return 1;
    }
    return 0;
}
static void bsp_ts0_service(uint32_t tick_fn)
{
    if (!g_ts0 || !g_ts0_any) return;
    g_tick_courant = tick_fn;
    /* second chance: at the next tick, the ROM's verdict decides the clock */
    if (g_sc.actif) {
        if (tick_fn == g_sc.tick + 1) {
            if (sc_rom_a_decode()) {
                int64_t off =(int64_t)g_sc.fn_sch - (int64_t)g_sc.tick - 0;
                if (off < 0) off += BSP_FN_MAX;
                g_sc.ok++; if (!g_trx_cale && !g_bcch_verrou) g_ts0_offset = off;
            } else {
                g_sc.ko++;
            }
        }
        g_sc.actif = 0;
    }
    if (calypso_bsp_sb_retenter()) return;
    if (g_ts0_offset != INT64_MIN) {
        int64_t w = ((int64_t)tick_fn + g_ts0_offset) % (int64_t)BSP_FN_MAX; if (w < 0) w += BSP_FN_MAX;
        {
            static int rattrape = -1, marge_r = 2, seuil_r = 30;
            if (rattrape < 0) { const char *e =NULL; rattrape = (e && *e == '1');
                                e =NULL;
                                e =NULL;
                                if (seuil_r <= marge_r) seuil_r = marge_r + 1; }
            int32_t retard = (int32_t)(g_ts0_fn_max - (uint32_t)w);
            const bool attendre =(g_dedie_ti != 0) && calypso_getenv("MS_MAGNETITE") != NULL;
            if (rattrape && g_ts0_any && !g_trx_cale && retard > seuil_r && !attendre) {
                int64_t saut = retard - marge_r;
                g_ts0_offset = (g_ts0_offset + saut) % (int64_t)BSP_FN_MAX;
                g_bcch_verrou = 0;
                w = ((int64_t)tick_fn + g_ts0_offset) % (int64_t)BSP_FN_MAX; if (w < 0) w += BSP_FN_MAX;
            }
        }
        /* a chaud */
        unsigned i = (unsigned)w % BSP_TS0_RING;
        bsp_horloge_publier((uint32_t)w, tick_fn, 1);
        if (g_ts0[i].valid && g_ts0[i].fn == (uint32_t)w && sb_double_on() && g_dedie_tn <= 0 &&
            bsp_ts0_est_fcch(g_ts0[i].bits) && calypso_rhea_dma_rx_armed() && calypso_rhea_dma_one_shot() &&
            calypso_rhea_dma_get_len_words() / 2 >= 190) {
            unsigned j = (unsigned)((w + 1) % BSP_FN_MAX) % BSP_TS0_RING;
            if (g_ts0[j].valid && g_ts0[j].fn == (uint32_t)((w + 1) % BSP_FN_MAX) && bsp_ts0_est_sb(g_ts0[j].bits)) {
                for (int pg = 0; pg < 2; pg++) { const uint16_t *a = sc_a_sch(pg); g_sc.a0[pg] = a ? a[0] : 0; }
                int64_t off_avant = g_ts0_offset;
                g_sb_variante = 1;
                bsp_ts0_livrer(tick_fn, j);           /* the next SCH, waveform D, in the window of attempt 1 */
                g_sb_variante = 0;
                if (!g_trx_cale) g_ts0_offset = off_avant;
                g_ts0[i].joue = 1;
                g_sc.actif = 1; g_sc.fn_sch = g_ts0[j].fn; g_sc.tick = tick_fn; g_sc.n++;
                return;
            }
        }
        if (g_ts0[i].valid && g_ts0[i].fn == (uint32_t)w) { bsp_ts0_livrer(tick_fn, i); return; }
        /* THE DSP RUNS AHEAD OF THE BTS: STEP BACK (optional). */
        if (g_dedie_tn > 0 && bsp_dedie_trame((uint32_t)w)) {
            /* Dedicated channel frame skipped entirely: out of reach of g_dedie_manques, which is
             * only touched in bsp_ts0_livrer(). */
            g_dedie_perdues++;
            bsp_dedie_etat(NULL);
        }
        {
            {
                static int16_t vide[2 * 256];
                const bool one_shot = calypso_rhea_dma_one_shot();
                int nwin  = one_shot ? calypso_rhea_dma_get_len_words() / 2 : 0;
                int marge = nwin >= 190 ? 21 : nwin >= 150 ? 3 : 0;
                int total = marge > 0 ? (nwin > marge + 148 ? nwin : marge + 148) : 148;
                if (total > 256) total = 256;
                memset(vide, 0, (size_t)(2 * total) * sizeof *vide);
                if (bsp_remplissage() != (const int16_t *)g_remplissage_ts0)
                    faux_air_bruit(vide, total);              /* background noise, not zeros (PM = 0) */
                calypso_bsp_rx_burst(0, (uint32_t)w, vide, 2 * total);
                bsp.bursts_written++;
                /* In continuous mode the frame must be 1250 samples, otherwise the ROM's symbol
                 * counter drifts: same fillers as bsp_ts0_livrer(). */
                if (!one_shot) {
                    for (int tn = 1; tn < 8; tn++) {
                        calypso_bsp_rx_burst((uint8_t)tn, (uint32_t)w, bsp_remplissage(), 2 * 148);
                    }
                }
            }
        }
        return;
    }
    bsp_horloge_publier(0, tick_fn, 0);
    for (unsigned k = 0; k < BSP_TS0_RING; k++) {
        unsigned i = (g_ts0_next + k) % BSP_TS0_RING;
        if (g_ts0[i].valid && !g_ts0[i].joue) { bsp_ts0_livrer(tick_fn, i); g_ts0_next = g_ts0[i].fn + 1; return; }
    }
}
static void bsp_trxd_readable(void *opaque)
{
    /* The bridge sends 8 header bytes + 4*148 I/Q = 600 bytes, and a burst at 4 SPS reaches 592
     * I/Q. */
    uint8_t buf[4096];
    struct sockaddr_in addr;
    socklen_t alen = sizeof(addr);

    ssize_t n = recvfrom(bsp.trxd_fd, buf, sizeof(buf), MSG_DONTWAIT,
                         (struct sockaddr *)&addr, &alen);
    if (n < 8) return;

    /* FEED-FP, leg 1/2 — INPUT. */

    /* Publish the DL I/Q: feeds the FB-STREAM ring (native correlator input) and the magnitude
     * measurement a_pm derives from. */
    if (n > 8) {
        bsp_iq_publish((const int16_t *)(buf + 8), (int)((n - 8) / 2));
    }

    /* Refine UL peer to actual DL sender (init-time default is bridge 127.0.0.1:5702 — DL source
     * confirms it or replaces it). */
    if (addr.sin_addr.s_addr != bsp.trxd_peer.sin_addr.s_addr ||
        addr.sin_port != bsp.trxd_peer.sin_port) {
        bsp.trxd_peer = addr;
    }

    /* TRXDv0 DL: tn(1) fn(4) rssi(1) toa(2) bits(148) = 156 bytes. */
    uint8_t  tn  = buf[0] & 0x07;
    uint32_t fn  = ((uint32_t)buf[1]<<24)|((uint32_t)buf[2]<<16)|
                   ((uint32_t)buf[3]<<8)|buf[4];
    if (n >= 8 + 148 && buf[6] == 0xA5) {
        air_ul_stocker(fn, tn, buf + 8);
        bsp.bursts_seen++;
        return;
    }
    bsp.last_att = (n > 5) ? buf[5] : 0;

    int nbits = (int)n - 8;  /* TRXDv0 header is 8 bytes (TS+FN+RSSI+ToA) */
    if (nbits > 148) nbits = 148;
    if (nbits <= 0) return;

    const uint8_t *bits = buf + 8;
    if (tn == 0 && nbits == 148) { bsp_ts0_stocker(fn, bits); return; }
    if (tn == g_dedie_tn && nbits == 148) {
        /* The dedicated channel: kept, without changing the pacing - bsp_ts0_livrer() will play it
         * instead of TS0 when the window is one-shot. */
        bsp_dedie_stocker(fn, bits);
    }
    if (tn >= 1 && tn <= 7 && nbits == 148) {
        /* The other timeslots of the SAME frame: they take the place of the zero filler in the
         * continuous frame. */
        bsp_autres_stocker(fn, tn, bits);
        bsp.bursts_seen++;
        return;
    }
    /* TS1..TS7 STOP HERE. */
    bsp.bursts_seen++;
    { static unsigned long n_hors; if (n_hors++ == 0 || n_hors % 20000 == 0)
          ; }
    return;
}

/* ---- Init ---- */

/* REALTIME drain callback: pulls the BSP UDP queue into DSP DMA at a 5 ms wall-clock rate (200/s). */

/* Track the firmware tpu_offset (relayed by QEMU in the TICK). */
void calypso_bsp_set_tpu_offset(int qbits)
{
    g_bsp_tpu_offset = qbits;
    if (g_dedie_tn <= 0) {
        g_tpu_ref = qbits;          /* no dedicated channel: the ARM is on TS0 */
    }
}

/* defined above, before the framing that applies it */
void calypso_bsp_toa_feedback(int toa)
{
    { static unsigned n; if (n++ < 40 || (n % 500) == 0)
        ; }
    return;
}

/* STREAM frame assembler. */
uint16_t g_remplissage_ts0[2 * 157];
#define g_remplissage g_remplissage_ts0
static bool bsp_source_toutes_ts;   /* the source delivers TS1..7 itself: no automatic fillers */
static BspBurstSlot *bsp_slot_exact(uint8_t tn, uint32_t fn)
{
    BspBurstQueue *qq = &bsp.q[tn];
    for (int i = 0; i < BSP_QUEUE_LEN; i++)
        if (qq->slot[i].valid && qq->slot[i].fn == fn) return &qq->slot[i];
    return NULL;
}
static void bsp_livrer_trame(uint32_t fn)
{
    static int16_t iq[2 * 256];
    const bool one_shot = calypso_rhea_dma_one_shot();
    bsp_source_toutes_ts = true;
    for (int tn = 0; tn < BSP_NUM_TN; tn++) {
        BspBurstSlot *sl = bsp_slot_exact((uint8_t)tn, fn);
        if (one_shot) {
            if (tn == 0 && sl) {
                int nwin = calypso_rhea_dma_get_len_words() / 2;
                int marge = nwin >= 190 ? 21 : nwin >= 150 ? 3 : 0;
                int total = nwin > marge + 148 ? nwin : marge + 148;
                if (total > 256) total = 256;
                int n = sl->n < 296 ? sl->n : 296;
                memset(iq, 0, sizeof iq);
                memcpy(iq + 2 * marge, sl->iq, (size_t)n * sizeof(int16_t));
                calypso_bsp_rx_burst(0, fn, iq, 2 * total);
                bsp.bursts_written++;
                { static unsigned nl; if (nl++ < 40 || nl % 2000 == 0) ; }
            }
        } else if (sl) {
            int n = sl->n < 296 ? sl->n : 296;
            int nwin = tn == 0 ? calypso_rhea_dma_get_len_words() / 2 : 0;
            int marge = nwin >= 190 ? 21 : nwin >= 150 ? 3 : 0;
            if (tn == 0 && marge > 0) {
                int total = nwin > marge + 148 ? nwin : marge + 148;
                if (total > 256) total = 256;
                memset(iq, 0, sizeof iq);
                memcpy(iq + 2 * marge, sl->iq, (size_t)n * sizeof(int16_t));
                calypso_bsp_rx_burst(0, fn, iq, 2 * total);
            } else
                calypso_bsp_rx_burst((uint8_t)tn, fn, sl->iq, n);
            bsp.bursts_written++;
            { static unsigned nl; if (tn == 0 && (nl++ < 40 || nl % 2000 == 0)) ; }
        } else {
            calypso_bsp_rx_burst((uint8_t)tn, fn, (const int16_t *)g_remplissage, 2 * 148);
        }
        if (sl) sl->valid = false;
    }
    for (int tn = 0; tn < BSP_NUM_TN; tn++)
        for (int i = 0; i < BSP_QUEUE_LEN; i++) {
            BspBurstSlot *s2 = &bsp.q[tn].slot[i];
            if (s2->valid && bsp_fn_delta(s2->fn, fn) < 0) { s2->valid = false; bsp.bursts_dropped_stale++; }
        }
    { static unsigned nl; if (nl++ < 3) ; }
}

static void bsp_attendre_trame(uint32_t tick_fn)
{
    return;
}

int calypso_bsp_service(uint32_t current_fn)
{
    int n = 0;
    /* 1) empty the UDP socket into the internal queue (bsp_trxd_readable) */
    while (bsp.trxd_fd >= 0 && n < 256) {
        unsigned long long before = bsp.bursts_seen;
        bsp_trxd_readable(NULL);
        if (bsp.bursts_seen == before) break;   /* recvfrom < 8: nothing left */
        n++;
    }
    /* FN-keyed TS0 store (bsp_ts0_service): arrival order until an SB fixes the ARM/tick offset,
     * then the burst of the ARM's frame at every tick. */
    bsp_attendre_trame(current_fn);
    bsp_ts0_service(current_fn);
    return n;
}

static void bsp_drain_cb(void *opaque)
{
    static int64_t last_target = 0;
    /* Drain the DL UDP socket HERE, off the reliable REALTIME timer. */
    {
        /* Direct PEEK on bsp.trxd_fd: is the data on THIS fd? */
        uint8_t tb[16]; struct sockaddr_in sa; socklen_t sl = sizeof(sa);
        errno = 0;
        (bsp.trxd_fd >= 0)
            ? recvfrom(bsp.trxd_fd, tb, sizeof(tb), MSG_DONTWAIT | MSG_PEEK,
                       (struct sockaddr *)&sa, &sl)
            : -99;
        for (int i = 0; i < 64 && bsp.trxd_fd >= 0; i++)
            bsp_trxd_readable(NULL);
    }
    if (bsp.dsp) {
        uint32_t cur_fn = calypso_trx_get_fn();
        calypso_bsp_deliver_buffered(cur_fn);
    }
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (last_target == 0) last_target = now;
    int64_t target = last_target + BSP_DRAIN_PERIOD_NS;
    while (target <= now) {
        target += BSP_DRAIN_PERIOD_NS;
    }
    last_target = target;
    timer_mod(bsp.drain_timer, target);
}

/* Replay callback: enqueue one burst per virtual TN slot. */
static void bsp_replay_cb(void *opaque)
{
    if (replay_idx < replay_count) {
        ReplayBurst *r = &replay_bursts[replay_idx++];
        bsp_enqueue(r->tn, r->fn, r->iq, r->n);
    } else if (replay_idx == replay_count && replay_count > 0) {
        replay_idx++;  /* prevent log spam */
    }
    timer_mod(replay_timer,
              qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + BSP_REPLAY_PERIOD_NS);
}

/* Load all bursts from a BSP_DUMP_RX_FILE-format dump into memory. */

/* RX delivery: end-of-transfer interrupt of the RIF-RX DMA channel. */
static void calypso_bsp_deliver(C54xState *dsp, int vec, int bit)
{
    (void)vec; (void)bit;
    c54x_interrupt_ex(dsp, C54X_IT_DMA_VEC, C54X_IT_DMA_BIT);
}

static size_t bsp_replay_load(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "bsp: replay %s: %s\n", path, strerror(errno));
        return 0;
    }
    size_t loaded = 0;
    size_t cap = 256;
    replay_bursts = calloc(cap, sizeof(ReplayBurst));
    if (!replay_bursts) { fclose(f); return 0; }
    while (1) {
        uint8_t hdr[12];
        if (fread(hdr, 1, 12, f) != 12) break;
        if (memcmp(hdr, "IQ16", 4) != 0) {
            break;
        }
        uint32_t fn = (uint32_t)hdr[4]
                    | ((uint32_t)hdr[5] << 8)
                    | ((uint32_t)hdr[6] << 16)
                    | ((uint32_t)hdr[7] << 24);
        uint8_t  tn = hdr[8];
        uint16_t n  = (uint16_t)hdr[9] | ((uint16_t)hdr[10] << 8);
        if (n == 0 || n > BSP_IQ_MAX_I16) {
            break;
        }
        if (loaded >= cap) {
            cap *= 2;
            ReplayBurst *grown = realloc(replay_bursts,
                                         cap * sizeof(ReplayBurst));
            if (!grown) {
                break;
            }
            replay_bursts = grown;
        }
        ReplayBurst *r = &replay_bursts[loaded];
        r->fn = fn;
        r->tn = tn;
        r->n  = n;
        if (fread(r->iq, sizeof(int16_t), n, f) != (size_t)n) {
            break;
        }
        loaded++;
    }
    fclose(f);
    return loaded;
}

void calypso_bsp_init(C54xState *dsp)
{
    bsp.dsp = dsp;
    calypso_manifest_once();
    /* DARAM target the BSP DMAs DL samples into. */
    bsp.daram_addr     =0x2a00;
    bsp.daram_len      =296;
    bsp.bursts_seen = 0;
    bsp.bursts_written = 0;
    bsp.bursts_dropped_no_window = 0;
    bsp.bypass_bdlena =0;
    bsp.inject_canary =0;
    bsp.bursts_dropped_queue_full = 0;
    bsp.bursts_dropped_stale = 0;
    memset(bsp.q, 0, sizeof(bsp.q));
    bsp.trxd_fd = -1;
    /* Pre-set UL peer to bridge default (TRXDv0 listener on 127.0.0.1:5702). */
    memset(&bsp.trxd_peer, 0, sizeof(bsp.trxd_peer));
    bsp.trxd_peer.sin_family = AF_INET;
    bsp.trxd_peer.sin_port   = htons(5702);
    bsp.trxd_peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bsp.trxd_peer_valid = true;

    /* Deterministic-replay short-circuit. */

    /* Bind UDP socket for TRXDv0 DL bursts from bridge/BTS. */
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd >= 0) {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

        const char *bind_addr_env = calypso_getenv("CALYPSO_BSP_BIND_ADDR");
        const char *bind_addr     = NULL;
        if (bind_addr_env && *bind_addr_env)
            bind_addr = bind_addr_env;
        else bind_addr = "0.0.0.0";

        /* Port override: lets a Python proxy (iq_proxy.py) sit between the source and QEMU. */
        const char *port_env = calypso_getenv("CALYPSO_BSP_PORT");
        int bsp_port = BSP_TRXD_PORT;
        if (port_env && *port_env) {
            int p = atoi(port_env);
            if (p > 0 && p < 65536) bsp_port = p;
        }
        struct sockaddr_in sa = {
            .sin_family = AF_INET,
            .sin_port = htons(bsp_port),
        };
        if (inet_aton(bind_addr, &sa.sin_addr) == 0) {
            sa.sin_addr.s_addr = htonl(INADDR_ANY);
            bind_addr = "0.0.0.0";
        }
        if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
            qemu_set_fd_handler(fd, bsp_trxd_readable, NULL, NULL);
            bsp.trxd_fd = fd;
        } else {
            fprintf(stderr, "bsp: TRXD bind %s:%d: %s\n",
                    bind_addr, bsp_port, strerror(errno));
            close(fd);
        }
    }

    /* Pre-init env-gated state so the first RACH burst does not pay for getenv/strtoul mid-run. */
    (void)d_rach_word_offset();
    (void)rach_force_bsic();

    bsp.drain_timer = timer_new_ns(QEMU_CLOCK_REALTIME, bsp_drain_cb, NULL);
    timer_mod(bsp.drain_timer,
              qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + BSP_DRAIN_PERIOD_NS);

}

/* ---- DL burst → DSP DARAM ---- */

/* g_remplissage and bsp_source_toutes_ts: defined before bsp_livrer_trame() */
void calypso_bsp_set_remplissage(const int16_t *iq, int n_int16)
{
    memset(g_remplissage, 0, sizeof g_remplissage);
    if (!iq || n_int16 <= 0) return;
    if (n_int16 > 2 * 157) n_int16 = 2 * 157;
    for (int i = 0; i < n_int16; i++) g_remplissage[i] = (uint16_t)iq[i];
}

uint32_t calypso_trx_get_fn(void);
static FILE *g_enreg_f;
static unsigned long g_enreg_n;
FILE *calypso_bsp_enreg_fichier(void)
{
    static int on = -1;
    static int tch_seul = 0; static unsigned long plafond = 60000;
    if (on < 0) { const char *e = calypso_getenv("CALYPSO_REJEU_ENREG"); on = !(e && *e == '0');
                  tch_seul = (e && !strcmp(e, "tch")) ? 1 : 0;
                  const char *m = calypso_getenv("CALYPSO_REJEU_ENREG_MAX"); if (m && *m) plafond = strtoul(m, NULL, 0); }
    if (tch_seul && g_dedie_genre != BSP_DEDIE_TCH) return NULL;
    /* any dedicated channel (SDCCH included): what corrupts the DSP state may precede the TCH */
    if (!on || g_dedie_tn <= 0 || g_enreg_n >= plafond)
        return NULL;
    if (!g_enreg_f)
        g_enreg_f = fopen("/dev/shm/calypso_rejeu_tch.bin", "wb");
    return g_enreg_f;
}
static void bsp_enreg_burst(uint8_t tn, uint32_t fn, const int16_t *iq, int n)
{
    FILE *f = calypso_bsp_enreg_fichier();
    if (!f) return;
    uint32_t t = calypso_trx_get_fn();
    int nwin = calypso_rhea_dma_one_shot() ? calypso_rhea_dma_get_len_words() : 0;
    uint8_t h[15] = { 'B', t >> 24, t >> 16, t >> 8, t, tn, fn >> 24, fn >> 16, fn >> 8, fn,
                      (uint8_t)calypso_rhea_dma_one_shot(), (uint8_t)(nwin >> 8), (uint8_t)nwin,
                      (uint8_t)(n >> 8), (uint8_t)n };
    fwrite(h, 1, sizeof h, f);
    fwrite(iq, sizeof(int16_t), (size_t)n, f);
    g_enreg_n++;
}

/* EXPORT OF THE DSP INPUT (observability). */
static void bsp_iq_exporter(const int16_t *iq, int n_int16)
{
    static int fd = -2;
    if (fd == -2) {
        const char *p =NULL;
        struct stat st;
        fd = -1;
        if (!p || !*p) {
            p = "/dev/shm/dsp_iq.fifo";
        }
        if (strcmp(p, "0") != 0) {
            if (stat(p, &st) != 0) {
                mkfifo(p, 0666);
            }
            if (stat(p, &st) == 0 && S_ISFIFO(st.st_mode)) {
                fd = open(p, O_RDWR | O_NONBLOCK | O_CLOEXEC);
            }
        }
    }
    if (fd < 0 || !iq || n_int16 < 2) {
        return;
    }
    int n = n_int16 > 2 * BSP_IQ_MAX_I16 ? 2 * BSP_IQ_MAX_I16 : n_int16;
    n &= ~1;
    int nonzero = 0;
    for (int i = 0; i < n; i++) {
        if (iq[i]) {
            nonzero = 1;
            break;
        }
    }
    if (!nonzero) {
        return;
    }
    float buf[2 * BSP_IQ_MAX_I16];
    for (int i = 0; i < n; i++) {
        buf[i] = iq[i] / 32768.0f;
    }
    if (write(fd, buf, n * sizeof(float)) < 0) {
        /* EAGAIN: FIFO full, nobody reading - dropped on purpose */
    }
}

void calypso_bsp_rx_burst(uint8_t tn, uint32_t fn,
                          const int16_t *iq, int n_int16)
{
    bsp.bursts_seen++;
    bsp_enreg_burst(tn, fn, iq, n_int16);
    bsp_iq_exporter(iq, n_int16);
    /* Publish the frame of the burst being handed over. */
    calypso_daram_last_fn = (unsigned)fn;
    g_depot_fn = (unsigned)fn; g_depot_seq++;

    if (!bsp.dsp) {
        return;
    }
    if (n_int16 <= 0 || iq == NULL) return;
    if (calypso_rhea_dma_one_shot() && calypso_rhea_dma_get_len_words() / 2 > 0 &&
        calypso_rhea_dma_get_len_words() / 2 < 150)
        bsp_pm_mav_noter(iq, n_int16,1.0);

    const bool continu = !calypso_rhea_dma_one_shot();
    {
        static int16_t plein[2 * 157];
        if (n_int16 <= 296 && continu) {
            int cible = 2 * (156 + ((tn == 3 || tn == 7) ? 1 : 0));
            memcpy(plein, iq, (size_t)n_int16 * sizeof(int16_t));
            memset(plein + n_int16, 0, (size_t)(cible - n_int16) * sizeof(int16_t));
            iq = plein; n_int16 = cible;
        }
    }

    {
        {
            uint16_t aad = calypso_rhea_dma_get_daram();
            if (aad && aad != bsp.daram_addr) {
                static uint16_t prev; static unsigned nl;
                if (aad != prev && nl < 8) {  prev = aad; nl++; }
                bsp.daram_addr = aad;
            }
            {
                uint16_t lw = calypso_rhea_dma_get_len_words();
                if (lw && lw != bsp.daram_len && lw <= 2048) {
                    bsp.daram_len = lw;
                }
            }
        }
    }
    {
        static int pfollow = -1;
        static long stride;
        static uint16_t base0;
        if (pfollow < 0) {
            pfollow =0;
            stride =0x180;
        }
        if (pfollow && bsp.dsp && bsp.dsp->api_ram && bsp.daram_addr) {
            uint16_t pg = bsp.dsp->api_ram[0x08D4 - 0x0800];
            if (!base0 || bsp.daram_addr < base0) base0 = bsp.daram_addr;
            if (pg & 2) {                       /* B_GSM_TASK: a task is armed */
                uint16_t cible = (uint16_t)(base0 + ((pg & 1) ? stride : 0));
                if (cible != bsp.daram_addr) {
                    static unsigned nl;
                    if (nl < 8) {
                        nl++;
                    }
                    bsp.daram_addr = cible;
                }
            }
        }
    }

    if (bsp.daram_addr == 0) {
        return;
    }

    if (bsp.dsp && bsp.dsp->api_ram) {
        static uint32_t obs_n = 0;
        /* 0x08E2 is d_dsp_state; d_dsp_page is 0x08D4 (calypso_fbsb.h). */
        obs_n++;
    }
    /* This wire announces an RX BURST: end of RIF-RX DMA transfer, hence vec30/bit14 (INT10n). */
    if (bsp.dsp && bsp.dsp->running &&
        !(bsp.dsp->ifr & (1 << C54X_IT_DMA_BIT))) {
        calypso_bsp_deliver(bsp.dsp, C54X_IT_DMA_VEC, C54X_IT_DMA_BIT);
        if (bsp.dsp->idle) bsp.dsp->idle = false;
    }

      c54x_task_md(bsp.dsp);

    /* RX-FBFLAGS on the LIVE path (rx_burst). */
    c54x_task_md(bsp.dsp);

       /* default target 0x8d00. */
      c54x_task_md(bsp.dsp);

    /* Deposit the WHOLE burst. */

    /* Load samples into the BSP serial port buffer (PORTR PA=0x0034). */
    {
        /* Same cap as the DARAM buffer (BSP_IQ_MAX_I16). */
        uint16_t samples[BSP_IQ_MAX_I16];
        int ns = n_int16 > BSP_IQ_MAX_I16 ? BSP_IQ_MAX_I16 : n_int16;
        for (int i = 0; i < ns; i++)
            samples[i] = (uint16_t)iq[i];
        c54x_bsp_load(bsp.dsp, samples, ns);
    }
    if (tn != 0) bsp_source_toutes_ts = true;
    if ((continu != 0) && tn == 0 && n_int16 <= 314 && !bsp_source_toutes_ts) {
        for (int ts = 1; ts < 8; ts++)
            c54x_bsp_load(bsp.dsp, g_remplissage, 2 * (156 + ((ts == 3 || ts == 7) ? 1 : 0)));
    }

    bsp.bursts_written++;

    /* I/Q dumps for offline analysis (e.g. */

    calypso_pcb_daram_lock_release();

    /* Fire BRINT0. */
    if (bsp.dsp && !(bsp.dsp->ifr & (1 << 5))) {
        calypso_bsp_deliver(bsp.dsp, 21, 5);
        if (bsp.dsp->idle) bsp.dsp->idle = false;
    }
}

/* ---- Deliver buffered burst when BDLENA fires ---- */
/* Called from calypso_tdma_tick (calypso_trx.c) each frame. */
void calypso_bsp_deliver_buffered(uint32_t current_fn)
{
    if (!bsp.dsp || bsp.daram_addr == 0) return;

    for (int tn = 0; tn < BSP_NUM_TN; tn++) {
        /* Drain ALL matchable bursts per call. */
        int rxwin = 0;
        BspBurstSlot *sl;
        while ((sl = rxwin ? bsp_take_nearest((uint8_t)tn, current_fn)
                           : bsp_take_for_fn(tn, current_fn)) != NULL) {

        if (bsp.dsp && bsp.dsp->api_ram) {
            static uint32_t obs_n = 0;
            /* 0x08E2 is d_dsp_state; d_dsp_page is 0x08D4 (calypso_fbsb.h). */
            obs_n++;
        }
        if (bsp.dsp && bsp.dsp->running &&
            !(bsp.dsp->ifr & (1 << C54X_IT_DMA_BIT))) {
            calypso_bsp_deliver(bsp.dsp, C54X_IT_DMA_VEC, C54X_IT_DMA_BIT);
            if (bsp.dsp->idle) bsp.dsp->idle = false;
        }

        /* Same rule as rx_burst: bound on the burst size and the buffer, never on the DMA-derived
         * page length. */
        int n = sl->n < BSP_IQ_MAX_I16 ? sl->n : BSP_IQ_MAX_I16;

        /* === SB-INPUT discriminator (phase based) === GMSK has a constant envelope, so
         * magnitude(I,Q) is constant for FCCH AND SCH. */
        {
            static unsigned db_log;
            const unsigned LIMIT = 600;
            if (db_log < LIMIT) {
                const int N = 22 < n / 2 ? 22 : n / 2;  /* N pairs ⇒ 2N samples */
                int nmax = 0;
                for (int i = 0; i < 2 * N && i < n; i++) {
                    int s = (int)sl->iq[i];
                    if (s < 0) s = -s;
                    if (s > nmax) nmax = s;
                }
                int same_sign = 0;
                int cross0 = 0;
                int cross_logged[8] = {0};
                int cross_log_cnt = 0;
                int n_cross = 0;
                for (int k = 1; k < N && n_cross < 11; k++) {
                    int I  = (int)sl->iq[2*k];
                    int Q  = (int)sl->iq[2*k + 1];
                    int Ip = (int)sl->iq[2*(k-1)];
                    int Qp = (int)sl->iq[2*(k-1) + 1];
                    /* Wide type to avoid overflow: I*Q reaches 1G, the difference 2G. */
                    long cross_l = (long)I * (long)Qp - (long)Q * (long)Ip;
                    int cross = cross_l > 0 ? 1 : (cross_l < 0 ? -1 : 0);
                    if (n_cross == 0) cross0 = cross;
                    else if (cross != 0 && cross == cross0) same_sign++;
                    if (cross_log_cnt < 8) cross_logged[cross_log_cnt++] = cross;
                    n_cross++;
                }
                const char *cat;
                if (nmax < 64) cat = "SILENT";
                else if (same_sign >= 8) cat = "TONAL_FB";
                else cat = "MODULATED";
                db_log++;
            }
        }

        /* apply_phase lives in c54x_bsp_load, where ALL feeds converge towards the RIF. */

        uint16_t samples[296];
        for (int i = 0; i < n && i < 296; i++)
            samples[i] = (uint16_t)sl->iq[i];
        c54x_bsp_load(bsp.dsp, samples, n > 296 ? 296 : n);

        /* woff is LOCAL: a static offset rolled across bursts. */
        unsigned woff = 0;
        calypso_pcb_daram_lock_acquire();
        for (int i = 0; i < n; i++) {
            uint16_t a = (uint16_t)(bsp.daram_addr + woff);
            uint16_t v = bsp.inject_canary ? 0xCAFE : (uint16_t)sl->iq[i];
            bsp.dsp->data[a] = v;
            bsp_daram_wr_bucket(a);
            woff++;
            if (woff >= bsp.daram_len) woff = 0;
        }
        calypso_pcb_daram_lock_release();
        bsp.bursts_written++;

        /* I/Q dump for the deliver_buffered path: the post-AFC samples handed to the correlator. */
        sl->valid = false;  /* consumed */

        /* === BRINT0 assert === Fire the BRINT0 IRQ (vec 21, IMR bit 5) after the DARAM write. */
        if (bsp.dsp && !(bsp.dsp->ifr & (1 << 5))) {
            calypso_bsp_deliver(bsp.dsp, 21, 5);
        }

        /* RX-FBFLAGS on the buffered path. */

        /* RX I/Q tap: when BSP_DUMP_RX_FILE is set, append the raw burst (n int16_t LE, interleaved
         * I/Q) to the file. */
        {
            static FILE *rx_dump_f = NULL;
            if (rx_dump_f) {
                uint8_t hdr[12] = {
                    'I','Q','1','6',
                    (uint8_t)(sl->fn      ), (uint8_t)(sl->fn >>  8),
                    (uint8_t)(sl->fn >> 16), (uint8_t)(sl->fn >> 24),
                    tn,
                    (uint8_t)(n      ), (uint8_t)(n >> 8),
                    0
                };
                fwrite(hdr, 1, 12, rx_dump_f);
                fwrite(sl->iq, sizeof(int16_t), n, rx_dump_f);
            }
        }

        if (bsp.bursts_written <= 10 || (bsp.bursts_written % 1000) == 0) {

            calypso_pcb_daram_lock_acquire();
            calypso_pcb_daram_lock_release();
        }

        /* Fire BRINT0 */
        if (bsp.dsp && !(bsp.dsp->ifr & (1 << 5))) {
            calypso_bsp_deliver(bsp.dsp, 21, 5);
            if (bsp.dsp->idle) bsp.dsp->idle = false;
        }
        }  /* end while drain */
    }
}

/* ---- UL burst → UDP to BTS ---- */

void calypso_bsp_send_ul(uint8_t tn, uint32_t fn, const uint8_t bits[148])
{
    if (bsp.trxd_fd < 0 || !bsp.trxd_peer_valid) return;

    /* TRXDv0 UL (TRX → BTS): tn(1) fn(4) rssi(1) toa(2) bits(148) = 156 bytes. */
    uint8_t pkt[8 + 148];
    pkt[0] = tn & 0x07;
    pkt[1] = (fn >> 24) & 0xff;
    pkt[2] = (fn >> 16) & 0xff;
    pkt[3] = (fn >>  8) & 0xff;
    pkt[4] =  fn        & 0xff;
    pkt[5] = 60;            /* RSSI → -60 dBm at the BTS */
    pkt[6] = 0; pkt[7] = 0; /* ToA256 = 0 (centered, no timing advance request) */
    for (int i = 0; i < 148; i++)
        pkt[8 + i] = bits[i] ? 127 : (uint8_t)(-127);

    sendto(bsp.trxd_fd, pkt, sizeof(pkt), 0,
           (struct sockaddr *)&bsp.trxd_peer, sizeof(bsp.trxd_peer));
}

bool calypso_bsp_tx_burst(uint8_t tn, uint32_t fn, uint8_t bits[148])
{
    if (!bsp.dsp || !bits) return false;

    bool any = false;
    calypso_pcb_daram_lock_acquire();
    for (int i = 0; i < 148; i++) {
        uint16_t w = bsp.dsp->data[0x0900 + i];
        bits[i] = (uint8_t)(w & 1);
        if (bits[i]) any = true;
    }
    calypso_pcb_daram_lock_release();

    return any;
}

/* ---- RACH access burst encoding ---- */
#include <osmocom/coding/gsm0503_coding.h>

/* d_rach lives in NDB at a struct offset that depends on the DSP version. */
#define D_RACH_DEFAULT_OFFSET 0x023A
static uint32_t d_rach_word_offset(void)
{
    static uint32_t cached = 0;
    static bool     done = false;
    if (done) return cached;
    cached = D_RACH_DEFAULT_OFFSET;
    done = true;
    return cached;
}

static int rach_force_bsic(void)
{
    static int cached = -2;
    if (cached != -2) return cached;
    /* Same empty-string-as-unset handling as d_rach_word_offset(). */
    cached = -1;
    return cached;
}

bool calypso_bsp_tx_rach_burst(uint32_t fn, uint8_t bits[148])
{
    if (!bsp.dsp || !bits) return false;

    /* Read d_rach from NDB. */
    uint32_t off = d_rach_word_offset();
    uint16_t d_rach = calypso_dsp_daram_read(bsp.dsp, 0x0800 + off);
    if (d_rach == 0) {
        /* Pre-LU : firmware hasn't written d_rach yet. */
        return false;
    }

    /* prim_rach.c:73 packs as: d_rach[7:0] = uic<<2 (or bsic<<2) d_rach[15:8] = ra (8-bit RACH
     * info) */
    uint8_t uic_or_bsic = (uint8_t)((d_rach & 0xFF) >> 2);
    uint8_t ra          = (uint8_t)((d_rach >> 8) & 0xFF);

    /* Optional BSIC override (probes whether wrong BSIC is the only blocker). */
    int forced = rach_force_bsic();
    if (forced >= 0) {
        uic_or_bsic = (uint8_t)forced;
    }

    /* gsm0503_rach_ext_encode writes 148 unpacked bits (ubit_t=uint8_t 0/1) into burst[]. */
    int rc = gsm0503_rach_ext_encode(bits, ra, uic_or_bsic, false);
    if (rc < 0) {
        return false;
    }

    return true;
}

/* Emit an UL RACH access burst from an EXPLICIT ra/bsic pair, bypassing the d_rach DARAM read. */
bool calypso_bsp_send_rach_ra(uint8_t ra, uint8_t bsic, uint32_t fn, uint8_t tn)
{
    int forced = rach_force_bsic();
    if (forced >= 0) bsic = (uint8_t)forced;
    uint8_t bits[148] = {0};
    int rc = gsm0503_rach_ext_encode(bits, ra, bsic, false);
    if (rc < 0) {
        return false;
    }
    calypso_bsp_send_ul(tn, fn, bits);   /* -> 127.0.0.1:5702 -> bridge g_bsp_fd */
    return true;
}
