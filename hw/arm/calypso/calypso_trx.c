/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"
#include "qemu/log.h"
#include "sysemu/runstate.h"
#include "sysemu/reset.h"
#include "exec/address-spaces.h"
#include "exec/cpu-common.h"
#include "hw/core/cpu.h"
#include "target/arm/cpu.h"
#include "hw/irq.h"
#include "hw/arm/calypso/calypso_api.h"
#include "hw/arm/calypso/calypso_l1_ops.h"
#include "hw/arm/calypso/calypso_trx.h"
#include "hw/arm/calypso/calypso_debug.h"
#include "hw/arm/calypso/calypso_inth.h"
/* l1-dsp/ is only linked under --enable-l1-dsp: WEAK symbol, tested before the
 * call, so this file stays common to both L1s (see the l1-dsp island). */
extern void calypso_twl3025_set_afc_dac(int16_t dac_value) __attribute__((weak));
#include "hw/arm/calypso/calypso_uart.h"
#include "hw/arm/calypso/calypso_timer.h"
#include "hw/arm/calypso/calypso_sim.h"
#include "hw/arm/calypso/calypso_dsp_pont.h"
#include <pthread.h>
#include <time.h>
#include <poll.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>

extern CalypsoUARTState *g_uart_modem;
extern CalypsoUARTState *g_uart_irda;

#define FRAME_IRQ_PULSE_NS     1000000

/* CPU KICK PERIOD.
 *
 * cpu_kick() does `cpu_exit(first_cpu)` + `qemu_notify_event()`: that is what
 * hands control back to the main loop, hence what lets the TDMA timer be
 * SERVED. As long as the CPU does not exit, an expired timer is seen by nobody.
 * The period has no measurable effect on the frame rate (flat from 5 ms down
 * to 0.29 ms): the per-frame cost is the work itself (lock-step serialises
 * the ARM and the DSP, and the C54x interpreter executes the frame).
 * CALYPSO_CPU_KICK_NS remains tunable for measurements. */
#define CPU_KICK_NS_DEFAUT     5000000    /* no measurable effect; default kept */
static int64_t cpu_kick_ns(void)
{
    static int64_t ns;
    if (!ns) {
        const char *e = getenv("CALYPSO_CPU_KICK_NS");
        ns = e ? (int64_t)strtoll(e, NULL, 0) : 0;
        if (ns < 10000 || ns > 100000000) {
            ns = CPU_KICK_NS_DEFAUT;
        }
    }
    return ns;
}
#define CPU_KICK_NS            cpu_kick_ns()

/* LOCK-STEP RETRY QUANTUM.
 *
 * When the ARM's l1_sync or the DSP has not finished, we do not block: the
 * TDMA tick is rescheduled a little later and we come back. That "little
 * later" is GSM_TDMA_NS/16 = 288 us. The quantum has no measurable effect on
 * the frame rate (/16 and /64 give the same rate).
 * What matters: a late frame must not be dropped. osmo-bts-trx cannot follow
 * a slow clock (its drift filter is an empty TODO, scheduler_trx.c:571); it
 * resynchronises and produces nothing meanwhile, i.e. gaps of ~200 frames.
 *
 * The TOTAL wait budget is preserved: the retry ceilings are scaled by the
 * same factor (see PONT_ATTENTES_MAX).
 * CALYPSO_PONT_RETRY_DIV allows measuring other values without rebuilding. */
#define PONT_RETRY_DIV_DEFAUT  16        /* no measurable effect; default kept */
static int pont_retry_div(void)
{
    static int div;
    if (!div) {
        const char *e = getenv("CALYPSO_PONT_RETRY_DIV");
        div = e ? atoi(e) : 0;
        if (div < 1 || div > 8192) {
            div = PONT_RETRY_DIV_DEFAUT;
        }
    }
    return div;
}
#define PONT_RETRY_NS      ((int64_t)GSM_TDMA_NS / pont_retry_div())
/* same wall-clock budget as 256 retries of GSM_TDMA_NS/16 */
#define PONT_ATTENTES_MAX  (256 * pont_retry_div() / 16)
#define IDLE_PC_LO             0x00823000u
#define IDLE_PC_HI             0x00826000u
#define INTH_MASK_ADDR         0xFFFFFA08u
#define BOOT_POLLS_BEFORE_BOOT 3
#define FN_SYNC_TOLERANCE      16
#define FN_SYNC_WINDOW         5

typedef struct CalypsoTRX {
    qemu_irq *irqs;
    MemoryRegion api_iomem;
    uint16_t *api_ram;          /* g_new0, or mmap of the bridge shared segment */
    /* EXTERNAL DSP (CALYPSO_DSP_EXTERN=<socket>|1): layer 1 is a real C54x
     * running inside c54x_exe instead of a gr-gsm shunt. API RAM is shared
     * through /dev/shm and the frame is locked by TICK/DONE (see
     * include/hw/arm/calypso/calypso_dsp_pont.h). */
    bool pont;
    bool pont_pending;          /* a TICK was sent, DONE not collected yet */
    int pont_fd;
    QEMUTimer *pont_boot_timer; /* clocks the DSP alone, before the firmware starts the TDMA */
    QEMUTimer *pont_watch_timer;/* [2026-12-06] hot plug: watches the DSP socket */
    char *pont_sock;            /* the DSP socket (CALYPSO_DSP_EXTERN), NULL: no external DSP */
    bool pont_absent_dit;       /* "no DSP yet" already said */
    unsigned pont_timeouts;
    uint64_t pont_frames;
    uint64_t pont_api_irqs;
    uint8_t dsp_page;
    bool bl_booted;
    unsigned bl_polls;
    unsigned bl_attente;        /* DOWNLOAD_STATUS reads in a row without LEAD_READY nor a write */
    uint32_t bl_lu_fn;          /* frame of the ARM's last DOWNLOAD_STATUS read (ARM lock) */
    MemoryRegion tpu_iomem;
    MemoryRegion tpu_ram_iomem;
    uint16_t tpu_regs[CALYPSO_TPU_SIZE / 2];
    bool dsp_en_a_relire;        /* DSP_EN written, not read back yet (tpu_read) */
    bool dsp_en_du;              /* consumed before that read: owed once */
    unsigned long dsp_en_rendus;
    uint16_t tpu_ram[CALYPSO_TPU_RAM_SIZE / 2];
    MemoryRegion tsp_iomem;
    uint16_t tsp_regs[CALYPSO_TSP_SIZE / 2];
    MemoryRegion ulpd_iomem;
    uint16_t ulpd_regs[CALYPSO_ULPD_SIZE / 2];
    uint32_t ulpd_counter;
    MemoryRegion sim_iomem;
    CalypsoSim *sim;
    QEMUTimer *tdma_timer;
    QEMUTimer *frame_irq_timer;
    QEMUTimer *kick_timer;
    QEMUTimer *veille_timer;
    uint32_t fn;
    int64_t fn_offset;
    int64_t fn_offset_hist[FN_SYNC_WINDOW];
    unsigned fn_offset_n;
    bool fn_synced;
    bool tdma_running;
    /* [2026-09-21] ARM FIRST (lock-step): the TICK of frame N is handed to the
     * DSP only once the firmware's l1_sync(N) is over (INTH end of service of
     * the frame IRQ). The TICK parameters are latched when the frame IRQ is
     * raised: DSP_EN and d_dsp_page then still describe the scenario the ARM
     * ended in frame N-1, i.e. the one the DSP must run in frame N.
     * [2026-09-21] Two phases: TICK before the ARM IRQ (the ROM's ISR reads
     * the page of N-1 and writes the R page), PONT_GO after l1_sync(N). */
    int      tick_phase;        /* 0: frame start, 1: waiting for phase A + the ARM's l1_sync */
    bool     deux_phases;       /* set while pont_echange() must flag the TICK */
    bool     phase_a_recue;     /* DONE|PHASE_A of this frame collected */
    bool     pont_phase_a_watch;
    bool     go_inutile;        /* single-phase DSP answered a final DONE already */
    uint64_t eoi_cible;         /* frame_eoi to reach before the TICK goes out */
    unsigned eoi_attentes, eoi_timeouts;
    unsigned eoi_longues;       /* l1_sync waits that went beyond 256 retries */
    uint8_t burst_ring[8];
    unsigned burst_w, burst_r;
    uint16_t burst_cur;
    uint32_t burst_last_fn;
    /* Request reference of the IMMEDIATE ASSIGNMENT, see pont_reqref_corrigee():
     * the RA of the last d_rach write, and the frame the firmware memorised for
     * each one (its last_rach, sampled once per frame). */
    uint8_t  rach_ra;
    bool     rach_ra_vue;
    uint32_t rach_fn[256];
    uint8_t  rach_file[8];       /* written RAs, waiting for their RACH_CONF */
    unsigned rach_file_w, rach_file_r;
    /* Dedicated channel to announce to the DSP at the next TICK (PONT_DCCH). */
    bool     dcch_a_dire;
    uint8_t  dcch_tn, dcch_ss;
    int      dcch_genre;
} CalypsoTRX;

static CalypsoTRX *g_trx;
static volatile uint32_t g_wall_fn;
static volatile bool g_wall_running;
static pthread_t g_wall_thread;

static bool pont_event_wake(void)
{
    static int enabled = -1;

    if (enabled < 0) {
        const char *e = getenv("CALYPSO_PONT_EVENT_WAKE");
        enabled = e && !strcmp(e, "1");
    }
    return enabled;
}

static void pont_watch_phase_a(CalypsoTRX *s, bool enabled);

static void pont_phase_a_readable(void *opaque)
{
    CalypsoTRX *s = opaque;

    pont_watch_phase_a(s, false);
    if (s->tick_phase == 1 && !s->phase_a_recue && runstate_is_running()) {
        timer_mod_anticipate_ns(s->tdma_timer,
                                qemu_clock_get_ns(QEMU_CLOCK_REALTIME));
    }
}

static void pont_watch_phase_a(CalypsoTRX *s, bool enabled)
{
    if (s->pont_fd < 0 || s->pont_phase_a_watch == enabled) {
        return;
    }
    s->pont_phase_a_watch = enabled;
    qemu_set_fd_handler(s->pont_fd, enabled ? pont_phase_a_readable : NULL,
                        NULL, enabled ? s : NULL);
}

void calypso_trx_frame_eoi(void)
{
    CalypsoTRX *s = g_trx;

    if (s && s->pont_fd >= 0 && s->tick_phase == 1 && s->phase_a_recue &&
        pont_event_wake()) {
        /* Recheck the EOI target in tdma_tick, outside the INTH write. */
        timer_mod_anticipate_ns(s->tdma_timer,
                                qemu_clock_get_ns(QEMU_CLOCK_REALTIME));
    }
}

uint16_t *calypso_api_ram(void)
{
    return g_trx->api_ram;
}

uint32_t calypso_trx_get_fn(void)
{
    if (!g_trx) {
        return 0;
    }
    int64_t fn = ((int64_t)g_trx->fn + g_trx->fn_offset) % (int64_t)GSM_HYPERFRAME;
    if (fn < 0) {
        fn += GSM_HYPERFRAME;
    }
    return (uint32_t)fn;
}

void calypso_trx_autosync_fn(uint32_t sch_fn)
{
    if (!g_trx) {
        return;
    }
    int64_t raw = (int64_t)sch_fn - (int64_t)g_trx->fn;

    /* gr-gsm/UDP/QEMU-loop latency can only delay the local fn read, hence
     * inflate fn and shrink the measured offset. The maximum over the last few
     * SCHs is the value closest to the truth. */
    g_trx->fn_offset_hist[g_trx->fn_offset_n % FN_SYNC_WINDOW] = raw;
    g_trx->fn_offset_n++;
    unsigned n = g_trx->fn_offset_n < FN_SYNC_WINDOW ? g_trx->fn_offset_n : FN_SYNC_WINDOW;
    int64_t offset = g_trx->fn_offset_hist[0];
    for (unsigned i = 1; i < n; i++) {
        if (g_trx->fn_offset_hist[i] > offset) {
            offset = g_trx->fn_offset_hist[i];
        }
    }

    int64_t drift = offset - g_trx->fn_offset;
    if (drift < 0) {
        drift = -drift;
    }
    if (g_trx->fn_synced && drift <= FN_SYNC_TOLERANCE) {
        return;
    }
    g_trx->fn_offset = offset;
    g_trx->fn_synced = true;
    fprintf(stderr, "[trx] FN clock aligned on the gr-gsm SCH: fn=%u offset=%lld (raw=%lld)\n",
            sch_fn, (long long)offset, (long long)raw);
}

/* ── external DSP bridge ──────────────────────────────────────────────── */
static bool pont_send(CalypsoTRX *s, uint32_t type, uint32_t a, uint32_t b, uint32_t c)
{
    CalypsoPontMsg m = { type, a, b, c };
    if (s->pont_fd < 0) {
        return false;
    }
    return send(s->pont_fd, &m, sizeof(m), MSG_NOSIGNAL) == (ssize_t)sizeof(m);
}

static bool pont_recv(CalypsoTRX *s, CalypsoPontMsg *m, int timeout_ms)
{
    if (timeout_ms) {
        struct pollfd pfd = { .fd = s->pont_fd, .events = POLLIN };
        if (poll(&pfd, 1, timeout_ms) <= 0) {
            return false;
        }
    }
    ssize_t n = recv(s->pont_fd, m, sizeof(*m), MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        return false;
    }
    if (n != (ssize_t)sizeof(*m)) {
        fprintf(stderr, "[trx] DSP bridge: connection lost (recv=%zd)\n", n);
        pont_watch_phase_a(s, false);
        close(s->pont_fd);
        s->pont_fd = -1;
        return false;
    }
    return true;
}

/* ── [2026-12-06] HOT PLUG of the external DSP ───────────────────────────
 *
 * CALYPSO_DSP_EXTERN=<socket>|1 names the socket of dspcon (c54x_exe --arm). The DSP may be
 * there at start or not, come later, leave and come back: a timer watches the socket.
 *   joins  -> shared API RAM (shm mmap'ed over the API window) + socket, then FIRMWARE REBOOT
 *   leaves -> private API RAM with the emulated bootloader, then FIRMWARE REBOOT
 * The reboot (machine reset: ELF reloaded, ARM at its entry, calypso_mb.c) is what lets the
 * firmware boot its DSP again (dsp_power_on: reset line -> PONT_RESET -> the C54x restarts in
 * its ROM loader). The mobile sees an L1 reset. The gr-gsm layer 1 stays disabled under
 * CALYPSO_DSP_EXTERN (its ports must not steal the bench's stream). */
static void api_emulated_bootloader(CalypsoTRX *s)
{
    /* Initial state of the EMULATED bootloader. With an external DSP the real ROM
     * bootloader (parked at 0xb41c by c54x_reset) posts IDLE in that cell and the real
     * L1 writes its version: touch nothing then. */
    s->api_ram[API_BL_STATUS / 2] = BL_STATUS_READY;
    s->api_ram[API_VERSION / 2] = API_VERSION_VALUE;
}

static void pont_boot_tick(void *opaque);

/* Try to join the DSP on s->pont_sock. Quiet when it is simply not there yet. */
static bool pont_attach(CalypsoTRX *s)
{
    struct stat st;
    if (stat(s->pont_sock, &st) < 0 || !S_ISSOCK(st.st_mode)) {
        return false;
    }
    int fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    struct sockaddr_un sa = { .sun_family = AF_UNIX };
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", s->pont_sock);
    if (fd < 0 || connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        if (fd >= 0) {
            close(fd);
        }
        return false;                 /* stale socket: nobody listens */
    }
    s->pont_fd = fd;
    CalypsoPontMsg m;
    if (!pont_send(s, PONT_HELLO, CALYPSO_API_WORDS, CALYPSO_PONT_MAGIC, 0) ||
        !pont_recv(s, &m, 2000) || m.type != PONT_HELLO_OK ||
        m.a != CALYPSO_API_WORDS || m.b != CALYPSO_PONT_MAGIC) {
        fprintf(stderr, "[trx] DSP bridge: handshake refused by %s (another QEMU on it?)\n",
                s->pont_sock);
        if (s->pont_fd >= 0) {
            close(s->pont_fd);
            s->pont_fd = -1;
        }
        return false;
    }
    int shm = shm_open(CALYPSO_PONT_SHM, O_RDWR, 0);
    if (shm < 0 || fstat(shm, &st) < 0 || st.st_size < CALYPSO_PONT_SHM_BYTES ||
        mmap(s->api_ram, CALYPSO_PONT_SHM_BYTES, PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_FIXED, shm, 0) != (void *)s->api_ram) {
        fprintf(stderr, "[trx] DSP bridge: API RAM %s unusable: %s\n",
                CALYPSO_PONT_SHM, strerror(errno));
        if (shm >= 0) {
            close(shm);
        }
        close(s->pont_fd);
        s->pont_fd = -1;
        return false;
    }
    close(shm);
    s->pont = true;
    s->pont_pending = false;
    s->pont_absent_dit = false;
    fprintf(stderr, "[trx] DSP bridge: shared API RAM (%s) + socket %s - the C54x "
            "is in c54x_exe, the gr-gsm layer 1 is disabled\n",
            CALYPSO_PONT_SHM, s->pont_sock);
    calypso_l1_disable("external DSP");
    /* The external DSP only runs on TICKs, but the firmware's dsp_power_on() waits
     * for the bootloader (IDLE) BEFORE enabling the TPU, which is what normally
     * starts the tick. Clocking it from here breaks that deadlock. */
    if (!s->pont_boot_timer) {
        s->pont_boot_timer = timer_new_ns(QEMU_CLOCK_REALTIME, pont_boot_tick, s);
    }
    timer_mod_ns(s->pont_boot_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + GSM_TDMA_NS);
    return true;
}

/* The DSP left (pont_recv closed the socket): back to the private API RAM. */
static void pont_detach(CalypsoTRX *s)
{
    if (s->pont_fd >= 0) {
        pont_watch_phase_a(s, false);
        close(s->pont_fd);
        s->pont_fd = -1;
    }
    if (s->pont_boot_timer) {
        timer_del(s->pont_boot_timer);
    }
    mmap(s->api_ram, CALYPSO_PONT_SHM_BYTES, PROT_READ | PROT_WRITE,
         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    s->pont = false;
    s->pont_pending = false;
    api_emulated_bootloader(s);
}

static void pont_watch(void *opaque)
{
    CalypsoTRX *s = opaque;
    if (s->pont && s->pont_fd >= 0) {
        /* The frame exchange only reads the socket in some states: a DSP that died
         * between two reads would go unnoticed. Hang-up seen here, nothing consumed. */
        struct pollfd p = { .fd = s->pont_fd, .events = POLLRDHUP };
        if (poll(&p, 1, 0) > 0 && (p.revents & (POLLHUP | POLLRDHUP | POLLERR))) {
            fprintf(stderr, "[trx] DSP bridge: connection lost (hang-up)\n");
            pont_watch_phase_a(s, false);
            close(s->pont_fd);
            s->pont_fd = -1;
        }
    }
    if (s->pont && s->pont_fd < 0) {
        fprintf(stderr, "\033[1;33m[trx] DSP gone (%s): firmware reboot WITHOUT the DSP\033[0m\n",
                s->pont_sock);
        pont_detach(s);
        qemu_system_reset_request(SHUTDOWN_CAUSE_GUEST_RESET);
    } else if (!s->pont) {
        if (pont_attach(s)) {
            fprintf(stderr, "\033[1;33m[trx] DSP joined (%s): firmware reboot WITH the DSP\033[0m\n",
                    s->pont_sock);
            qemu_system_reset_request(SHUTDOWN_CAUSE_GUEST_RESET);
        } else if (!s->pont_absent_dit) {
            s->pont_absent_dit = true;
            fprintf(stderr, "\033[1;33m[trx] no DSP on %s: the firmware runs without it; "
                    "start dspcon, it is taken hot\033[0m\n", s->pont_sock);
        }
    }
    timer_mod_ns(s->pont_watch_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + 500 * 1000000LL);
}

/* Machine reset (firmware reboot): the frame state starts over, as at power-on. */
static void calypso_trx_reset(void *opaque)
{
    CalypsoTRX *s = opaque;
    s->tdma_running = false;
    timer_del(s->tdma_timer);
    s->fn = 0;
    s->fn_synced = false;
    s->fn_offset_n = 0;
    s->tick_phase = 0;
    s->phase_a_recue = false;
    s->pont_pending = false;
    s->pont_timeouts = 0;
    s->bl_attente = 0;
    s->bl_polls = 0;
    s->dsp_en_a_relire = false;
    s->dsp_en_du = false;
    memset(s->tpu_regs, 0, sizeof(s->tpu_regs));
    if (s->pont) {
        /* the new firmware boots the DSP: its bootloader posts IDLE again */
        s->api_ram[API_BL_STATUS / 2] = 0;
        timer_mod_ns(s->pont_boot_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + GSM_TDMA_NS);
    } else {
        api_emulated_bootloader(s);
    }
}

/* ── Request reference of the IMMEDIATE ASSIGNMENT (DSP setup) ───────────
 *
 * The mobile accepts an IMM ASS only if its request reference matches
 * EXACTLY what ITS layer 1 confirmed: gsm48_match_ra() (osmocom-bb
 * gsm48_rr.c:3359) compares the RA *and* T1'/T2/T3, and otherwise logs
 * "request %02x matches but not frame number".
 *
 * The bench does not transmit the access burst in the frame the firmware
 * believes it did: pont.py schedules it on ITS own clock (pont/uplink.py,
 * _poll_rach -> _next_fn(4, ...)), several frames later. The BTS therefore
 * stamps the reference with another frame and the mobile discards the
 * assignment (it stays in "connection pending", never sets up an uplink
 * SDCCH task; on the BSC side, SDCCH lchans end in "lchan allocation
 * failed ... Timeout").
 *
 * The gr-gsm layer 1 fixes this by rewriting bytes 8-9 of the block
 * (l1-grgsm/calypso_l1_grgsm.c:836-845, feed_agch). With an external DSP it
 * is disabled, so the same thing is done here, on the ARM read of the
 * relevant a_cd word, from the firmware's "last_rach" — the frame the
 * firmware itself memorised and reported in L1CTL_RACH_CONF.
 *
 * The fix is only applied if the assignment's RA is the one of the last
 * d_rach write: otherwise the assignment answers an attempt older than
 * last_rach, and forging a match would be worse than the failure.
 * MONTANT_REQREF=0 disables the correction.
 */
static uint32_t pont_last_rach_fn(void)
{
    static uint32_t adr;
    static int cherche;
    if (!cherche) {
        cherche = 1;
        adr = calypso_firmware_symbol("last_rach");
        fprintf(stderr, "[trx] request reference: last_rach %s (%s)\n",
                adr ? "found" : "NOT FOUND",
                calypso_firmware_elf() ? calypso_firmware_elf() : "no ELF");
    }
    if (!adr) {
        return 0;
    }
    uint32_t fn = 0;
    cpu_physical_memory_read(adr, &fn, sizeof(fn));
    return le32_to_cpu(fn);
}

/* RA -> transmit frame pairing.
 *
 * The RAs are queued when d_rach is written, and every L1CTL_RACH_CONF (seen
 * by calypso_dcch_tap.c in the sercomm stream) dequeues one. In a burst of
 * attempts the firmware writes the d_rach of the next attempt BEFORE
 * last_rach has moved for the previous one, so sampling last_rach.fn once per
 * frame would attribute the frame to the wrong RA. The queue is the same
 * pairing the mobile does, which stores cr_ra and the RACH_CONF fn together in
 * cr_hist -- exactly the value gsm48_match_ra() will compare. */
/* calypso_dcch_tap.c has just learnt the mobile's dedicated channel. It is not
 * sent right away: the bridge protocol is synchronous, and a message slipped
 * in while waiting for a PONT_GO would be ignored by the DSP. It goes out
 * just before the next TICK. */
void calypso_trx_dcch(int genre, int ss, int tn)
{
    CalypsoTRX *s = g_trx;
    if (!s || !s->pont) {
        return;
    }
    s->dcch_genre = genre;
    s->dcch_ss = (uint8_t)ss;
    s->dcch_tn = (uint8_t)tn;
    s->dcch_a_dire = true;
}

void calypso_trx_rach_conf(uint32_t fn)
{
    CalypsoTRX *s = g_trx;
    if (!s || !fn) {
        return;
    }
    if (s->rach_file_r == s->rach_file_w) {
        static unsigned n;
        if (n++ < 5) {
            fprintf(stderr, "[trx] RACH_CONF fn=%u with no pending RA\n", fn);
        }
        return;
    }
    uint8_t ra = s->rach_file[s->rach_file_r++ % ARRAY_SIZE(s->rach_file)];
    s->rach_fn[ra] = fn;
    s->rach_ra = ra;
    s->rach_ra_vue = true;
}

static bool pont_reqref_corrigee(CalypsoTRX *s, hwaddr woff, uint16_t *out)
{
    static int actif = -1;
    if (actif < 0) {
        const char *e = getenv("MONTANT_REQREF");
        actif = (e && *e == '0') ? 0 : 1;
    }
    /* MONTANT_REQREF=0 (max ROM profile): always compare and log, but never
     * rewrite -- the BTS reference reaches the firmware as is, like on a real
     * phone (if it does not recognise it, it sends another RACH). */
    if (woff != API_NDB + NDB_A_CD + 14) {
        return false;
    }

    /* a_cd: word 0 = status, the 23 L2 bytes start at word 3 (byte +6).
     * L3 = [pseudo-length, PD, type, ...] -> 06 3f = IMMEDIATE ASSIGNMENT,
     * the RA is byte 7 and the request reference bytes 8-9. */
    const uint8_t *d = (const uint8_t *)s->api_ram + API_NDB + NDB_A_CD + 6;
    if (d[1] != 0x06 || d[2] != 0x3f) {
        return false;
    }
    uint32_t memo = s->rach_fn[d[7]];
    if (!memo && s->rach_ra_vue && d[7] == s->rach_ra) {
        memo = pont_last_rach_fn();
    }
    if (!memo) {
        static unsigned n;
        if (n++ < 5) {
            fprintf(stderr, "[trx] IMM ASS ra=0x%02x: no frame stored "
                    "for this RA - reference left as is\n", d[7]);
        }
        return false;
    }

    uint16_t t1p = (uint16_t)((memo / 1326u) % 32u);
    uint8_t t2 = (uint8_t)(memo % 26u);
    uint8_t t3 = (uint8_t)(memo % 51u);
    uint8_t o8 = (uint8_t)((t1p << 3) | ((t3 >> 3) & 7));
    uint8_t o9 = (uint8_t)(((t3 & 7) << 5) | (t2 & 0x1f));
    *out = (uint16_t)(o8 | (o9 << 8));

    if (*out != (uint16_t)(d[8] | (d[9] << 8)) && !actif) {
        static unsigned n0;
        if (n0++ < 20)
            fprintf(stderr, "[trx] IMM ASS ra=0x%02x: BTS reference != last_rach (fn=%u), "
                    "left as is (MONTANT_REQREF=0)\n", d[7], memo);
        return false;
    }
    if (*out != (uint16_t)(d[8] | (d[9] << 8))) {
        static unsigned n;
        if (n++ < 20) {
            uint8_t at1 = (d[8] >> 3) & 0x1f;
            uint8_t at3 = (uint8_t)(((d[8] & 7) << 3) | ((d[9] >> 5) & 7));
            uint8_t at2 = d[9] & 0x1f;
            fprintf(stderr, "[trx] IMM ASS ra=0x%02x: BTS reference %u/%u/%u "
                    "-> %u/%u/%u (last_rach fn=%u)\n",
                    d[7], at1, at2, at3, t1p, t2, t3, memo);
        }
    } else {
        /* The ROM's RACH goes out at its own fn (c54x_exe tsp_tx, PONT_UL_RAW): the
         * BTS reference is already the one the firmware expects, nothing to rewrite.
         * Logged for the coverage table (99-couverture.sh: ROM path). */
        static unsigned n;
        if (n++ < 20)
            fprintf(stderr, "[trx] IMM ASS ra=0x%02x: reference %u/%u/%u same as last_rach (fn=%u), nothing to rewrite\n",
                    d[7], t1p, t2, t3, memo);
    }
    return true;
}

static void pont_echange(CalypsoTRX *s);
static void pont_boot_pas(CalypsoTRX *s);

/* CALYPSO_PONT_BOOT_POLL (default 1): see api_read, LEAD_READY wait */
static bool pont_boot_poll(void)
{
    static int v = -1;
    if (v < 0) {
        const char *e = getenv("CALYPSO_PONT_BOOT_POLL");
        v = (e && *e == '0') ? 0 : 1;
    }
    return v;
}

static uint64_t api_read(void *opaque, hwaddr off, unsigned size)
{
    CalypsoTRX *s = opaque;
    if (off >= CALYPSO_API_SIZE) {
        return 0;
    }
    const uint16_t *src = &s->api_ram[off / 2];
    uint64_t val = (size == 2) ? src[0] :
                   (size == 4) ? ((uint32_t)src[0] | ((uint32_t)src[1] << 16)) :
                   ((const uint8_t *)src)[off & 1];
    if (s->pont && (size == 2 || size == 4)) {
        uint16_t fix;
        if (size == 2) {
            if (pont_reqref_corrigee(s, off, &fix)) {
                val = fix;
            }
        } else {
            if (pont_reqref_corrigee(s, off, &fix)) {
                val = (val & 0xFFFF0000u) | fix;
            }
            if (pont_reqref_corrigee(s, off + 2, &fix)) {
                val = (val & 0x0000FFFFu) | ((uint32_t)fix << 16);
            }
        }
    }
    if (size != 2) {
        return val;
    }

    if (s->pont) {
        /* The external C54x writes d_task_d / d_burst_d into the read page
         * itself, and its ROM bootloader (parked at 0xb41c) answers the
         * BL_CMD_STATUS commands itself. The emulation below, written for the
         * DSP-less shunt, would force IDLE after three reads, BEFORE the DSP
         * has seen the command, making it miss the startup COPY_BLOCK. */
        /* DSP DOWNLOAD TIMED IN LOOP ITERATIONS. The TI firmware (leadapi.c,
         * LA_LoadPage) waits for LEAD_READY in DOWNLOAD_STATUS (= 0x0FFE) for at most
         * LA_TIMEOUT = 10000 reads: a few ms on the real Calypso, a few us here, while
         * the DSP only advances one frame per bridge exchange. Without help the
         * download may end in LA_ERR_TIMEOUT (DSP left in its bootloader, version read
         * 4e2a, neither L1 nor audio). Before the TDMA runs, a read of 0x0FFE without
         * LEAD_READY therefore advances the DSP by one frame every 32 reads.
         * CALYPSO_PONT_BOOT_POLL=0 disables this. */
        if (off == API_BL_STATUS) {
            s->bl_lu_fn = s->fn + 1;    /* +1: 0 = never read */
        }
        if (off == API_BL_STATUS && val != 1 && !s->tdma_running && pont_boot_poll()) {
            if ((++s->bl_polls & 31) == 0) {
                pont_boot_pas(s);
                val = s->api_ram[API_BL_STATUS / 2];
            }
        }
        return val;
    }
    uint16_t rv;
    if (calypso_l1_do_api_read_override((uint32_t)off, &rv)) {
        val = rv;
    }
    if (off == API_R_PAGE(0) + RP_D_TASK_D || off == API_R_PAGE(1) + RP_D_TASK_D) {
        s->burst_cur = s->burst_ring[s->burst_r++ & 7u];
        if (val == 0 && calypso_l1_do_si_valid()) {
            val = ALLC_DSP_TASK;
        }
    }
    if (off == API_R_PAGE(0) + RP_D_BURST_D || off == API_R_PAGE(1) + RP_D_BURST_D) {
        val = (uint16_t)((s->burst_cur + 3) & 3);
    }
    /* EMULATED bootloader, firmware that only WAITS: a TI L1 built without the DSP
     * patch download (FreeCalypso Magnetite, DWNLD 0: l1_func.c dsp_power_on) never
     * writes 0 into DOWNLOAD_STATUS; it loops, interrupts masked, until it reads
     * LEAD_READY (1), which the real ROM bootloader posts by itself after the reset.
     * The cell starts at 2 here, so that loop never ended (black C139 screen). A long
     * run of reads without LEAD_READY and without a write is that wait: answer it. */
    if (off == API_BL_STATUS && s->bl_booted && val != BL_STATUS_BOOT &&
        ++s->bl_attente > 1000) {
        s->bl_attente = 0;
        s->api_ram[API_BL_STATUS / 2] = BL_STATUS_BOOT;
        val = BL_STATUS_BOOT;
        fprintf(stderr, "[trx] emulated DSP bootloader: the firmware waits for LEAD_READY "
                "without asking for a reset, LEAD_READY posted\n");
    }
    if (off == API_BL_STATUS && !s->bl_booted && ++s->bl_polls > BOOT_POLLS_BEFORE_BOOT) {
        s->api_ram[API_BL_STATUS / 2] = BL_STATUS_BOOT;
        s->api_ram[API_VERSION / 2] = API_VERSION_VALUE;
        s->api_ram[API_VERSION2 / 2] = 0;
        s->bl_booted = true;
        val = BL_STATUS_BOOT;
    }
    return val;
}

static void api_write(void *opaque, hwaddr off, uint64_t value, unsigned size)
{
    CalypsoTRX *s = opaque;
    if (off >= CALYPSO_API_SIZE) {
        return;
    }
    if (size == 2) {
        s->api_ram[off / 2] = (uint16_t)value;
    } else if (size == 4) {
        s->api_ram[off / 2] = (uint16_t)value;
        s->api_ram[off / 2 + 1] = (uint16_t)(value >> 16);
    } else {
        ((uint8_t *)s->api_ram)[off] = (uint8_t)value;
    }
    /* [2026-09-17] AFC RELAY. The firmware's afc_load_dsp() writes
     * dsp_api.db_w->d_afc (word 15 of the W page: byte 0x001E on page 0,
     * 0x0046 on page 1). On silicon the DSP serialises it to the TWL3025 over
     * the TSP; here this hook is the only relay. Without it the sample
     * rotation never moves, the frequency error seen by the FB detector never
     * converges, the firmware never reaches the SB threshold (800 Hz) and
     * replays FB forever. Measured on a deterministic replay: df ~ thousands
     * of Hz without the relay, below 100 Hz with it, and the 224 SB attempts
     * do take place. */
    if ((off == 0x001E || off == 0x0046) && size == 2 && calypso_twl3025_set_afc_dac) {
        calypso_twl3025_set_afc_dac((int16_t)(uint16_t)value);
    }

    /* The whole window, for the L1s that decode it (the C54x). Order matters:
     * after the store above and before the named hooks below, so an L1 that
     * reads API RAM back from this callback sees the value just written. */
    if (size == 2) {
        calypso_l1_do_api_write_observed((uint32_t)off, (uint16_t)value, size);
    }

    if (size == 2 && (off == API_W_PAGE(0) + WP_D_BURST_D ||
                      off == API_W_PAGE(1) + WP_D_BURST_D)) {
        uint32_t wfn = calypso_l1_do_l1s_fn();
        if (wfn != s->burst_last_fn + 1) {
            s->burst_w = s->burst_r = 0;
        }
        s->burst_last_fn = wfn;
        s->burst_ring[s->burst_w++ & 7u] = (uint8_t)(value & 3);
        calypso_l1_do_burst_written((uint16_t)value);
    }
    if (off == API_NDB + NDB_D_RACH && value != 0 && (size == 2 || size == 4)) {
        /* prim_rach.c:72 writes (uic|bsic)<<2 | ra<<8 just before setting
         * d_task_ra. The RA is kept: pont_reqref_corrigee() uses it to correct
         * only the assignment that answers THIS attempt. */
        uint8_t ra = (uint8_t)((value >> 8) & 0xff);
        if (s->rach_file_w - s->rach_file_r >= ARRAY_SIZE(s->rach_file)) {
            s->rach_file_r++;   /* queue full: drop the oldest */
        }
        s->rach_file[s->rach_file_w++ % ARRAY_SIZE(s->rach_file)] = ra;
        calypso_l1_do_rach_written((uint16_t)value, s->fn);
    }
    if (off == API_NDB + NDB_D_DSP_PAGE && size == 2) {
        s->dsp_page = value & 1;
        calypso_l1_do_page_written((uint16_t)value);
    }
    if (off == API_BL_STATUS) {
        s->bl_attente = 0;
        if (value == 0 && !s->pont) {
            s->bl_booted = false;
            s->bl_polls = 0;
        } else if (value == BL_STATUS_READY) {
            /* With an external DSP this value is in fact BL_CMD_COPY_BLOCK
             * (2): the real bootloader consumes it, so leave API RAM alone. */
            if (!s->pont) {
                s->api_ram[API_VERSION / 2] = API_VERSION_VALUE;
                s->api_ram[API_VERSION2 / 2] = 0;
            }
            uint16_t mask;
            cpu_physical_memory_read(INTH_MASK_ADDR, &mask, 2);
            mask &= ~(1 << CALYPSO_IRQ_API);
            cpu_physical_memory_write(INTH_MASK_ADDR, &mask, 2);
            if (!s->pont) {
                s->api_ram[API_NDB / 2] = 0;
            }
        }
    }
}

void calypso_trx_dsp_reset_line(bool active)
{
    static bool precedent;
    CalypsoTRX *s = g_trx;
    if (s && s->pont && precedent && !active) {
        /* Reset release: the boot ROM restarts at 0xff80, posts IDLE and
         * parks at 0xb41c, ready for the ARM COPY_BLOCKs. This is the ONLY
         * point where the C54x is reset - never on a bootloader command, which
         * would destroy the pending command. */
        /* The reset goes to c54x_exe asynchronously. The LEAD_READY (1) left in 0x0FFE
         * by the bootloader from BEFORE the reset would otherwise be read right away by
         * the ARM (Magnetite, l1_func.c dsp_power_on), which would write its start command
         * there (2, address 0x7000); the bootloader restarted by the reset would then
         * rewrite 1 (ROM b419) and the start would be lost (DSP stuck in its 0xb41c loop).
         * On the real Calypso the bootloader restarts within a few us, before the ARM
         * read. The word is therefore cleared: the ARM waits for the LEAD_READY of the
         * NEW bootloader (api_read advances the DSP during that wait). */
        s->api_ram[API_BL_STATUS / 2] = 0;
        pont_send(s, PONT_RESET, 0, 0, 0);
        fprintf(stderr, "[trx] DSP bridge: RESET_DSP released by the firmware -> "
                "PONT_RESET (fn=%u)\n", s->fn);
    }
    precedent = active;
}

static const MemoryRegionOps api_ops = {
    .read = api_read,
    .write = api_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void tpu_done(CalypsoTRX *s)
{
    s->tpu_regs[TPU_CTRL / 2] &= ~TPU_CTRL_EN;
    calypso_tpu_run_scenario(s->tpu_ram, s->fn, s->tpu_regs);
    qemu_irq_raise(s->irqs[CALYPSO_IRQ_API]);
}

static void tdma_tick(void *opaque);

/* Externally imposed beat, at a given frame number: the clock master of the
 * C54x L1, where the DSP TINT0 timer drives the TDMA rather than the platform
 * wall clock. L1 -> platform direction, hence a direct symbol and not a vtable
 * entry (see calypso_l1_ops.h): only one implementation is possible. */
void calypso_trx_force_tick(uint32_t fn)
{
    if (!g_trx) {
        return;
    }
    g_trx->fn = fn;
    tdma_tick(g_trx);
}

static void tdma_start(CalypsoTRX *s);

static uint64_t tpu_read(void *o, hwaddr off, unsigned sz)
{
    CalypsoTRX *s = o;
    if (off == TPU_IT_DSP_PG) {
        return s->dsp_page;
    }
    /* [2026-12-03] DSP_EN READ BACK AT LEAST ONCE (CALYPSO_TPU_DSP_EN_RELU=1, the TI firmware).
     * The TI layer 1 arms the DSP frame interrupt with
     *     TPU_CTRL |= 0x10;  while (!(TPU_CTRL & 0x10));
     * (Magnetite, RAM 0x8125da: orr/strh then ldrh / lsr #5 / bcc). On silicon the bit stays set
     * until the frame. Here the TICK consumes it (pont_tick_b) from the timer, which may run
     * BETWEEN the write and the first read: the loop then never ends. The ARM stays in it with
     * its interrupts on - the frames go on, but no task runs any more (keypad dead, no SIM
     * poll, screen frozen) and DSP_EN is never set again (the DSP gets no frame interrupt:
     * 0 instruction per frame, d_fn frozen - the call of 22:18 lost its TCH after one second).
     * Seen live: PC=0x8125e4 on every sample, TPU_CTRL=0x0400. So a DSP_EN consumed before the
     * firmware read it back is shown ONCE to the next read. */
    if (off == TPU_CTRL) {
        uint16_t v = s->tpu_regs[TPU_CTRL / 2];
        s->dsp_en_a_relire = false;
        if (s->dsp_en_du) {
            s->dsp_en_du = false;
            v |= TPU_CTRL_DSP_EN;
            s->dsp_en_rendus++;
            if (s->dsp_en_rendus <= 5 || s->dsp_en_rendus % 100 == 0) {
                fprintf(stderr, "[tpu] DSP_EN consumed by the TICK before the firmware read it back: "
                                "shown once to this read (fn=%u, %lu times)\n", (unsigned)s->fn, s->dsp_en_rendus);
            }
        }
        return v;
    }
    return (off / 2 < CALYPSO_TPU_SIZE / 2) ? s->tpu_regs[off / 2] : 0;
}

/* DSP_EN leaves TPU_CTRL: owed to the firmware if it has not read it back yet (see tpu_read). */
static void tpu_dsp_en_consommer(CalypsoTRX *s)
{
    static int relu = -1;
    if (relu < 0) { const char *e = getenv("CALYPSO_TPU_DSP_EN_RELU"); relu = (e && *e == '1'); }
    if (relu && s->dsp_en_a_relire && (s->tpu_regs[TPU_CTRL / 2] & TPU_CTRL_DSP_EN)) {
        s->dsp_en_du = true;
    }
    s->dsp_en_a_relire = false;
    s->tpu_regs[TPU_CTRL / 2] &= (uint16_t)~TPU_CTRL_DSP_EN;
}

static void tpu_write(void *o, hwaddr off, uint64_t val, unsigned sz)
{
    CalypsoTRX *s = o;
    /* DSP_EN RISING in this write, and only then (see tpu_read): a later read-modify-write that
     * merely keeps the bit (TPU_CTRL |= EN) is not followed by a read-back. Counting those made
     * the bit "owed" on nearly every frame (2100 times in 4576 frames, first try) and the next
     * read-modify-write then wrote it back: a DSP frame interrupt on frames without a page. */
    bool dsp_en_monte = off == TPU_CTRL && (val & TPU_CTRL_DSP_EN) &&
                        !(s->tpu_regs[TPU_CTRL / 2] & TPU_CTRL_DSP_EN);
    if (off / 2 < CALYPSO_TPU_SIZE / 2) {
        s->tpu_regs[off / 2] = val;
    }
    if (off == TPU_CTRL) {
        if (dsp_en_monte) {
            s->dsp_en_a_relire = true;
        }
        s->dsp_en_du = false;
    }
    if (off == TPU_CTRL && (val & TPU_CTRL_EN)) {
        s->tpu_regs[TPU_CTRL / 2] &= ~(TPU_CTRL_EN | TPU_CTRL_IDLE);
        tpu_done(s);
        /* The TI layer 1 (FreeCalypso Magnetite, tpudrv.c) never touches
         * TPU_INT_CTRL: the MCU frame IRQ is enabled at reset and the TDMA runs
         * as soon as the TPU is enabled (TP_Enable). Nucleus needs this start for
         * its tick (IQ_FrameHandler -> TMT_Timer_Interrupt), and the UARTs are
         * pumped by tdma_tick. osmocom-bb writes TPU_INT_CTRL beforehand, so
         * nothing changes for it. */
        if (!s->tdma_running && !(s->tpu_regs[TPU_INT_CTRL / 2] & ICTRL_MCU_FRAME)) {
            fprintf(stderr, "[trx] TPU enabled (TP_Enable) without a TPU_INT_CTRL write: TDMA starts\n");
            tdma_start(s);
        }
    }
    if (off == TPU_INT_CTRL && !(val & ICTRL_MCU_FRAME) && !s->tdma_running) {
        tdma_start(s);
    }
    if (off == TPU_IT_DSP_PG) {
        s->dsp_page = val & 1;
    }
}

static const MemoryRegionOps tpu_ops = {
    .read = tpu_read,
    .write = tpu_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static uint64_t tpu_ram_read(void *o, hwaddr off, unsigned sz)
{
    CalypsoTRX *s = o;
    return (off / 2 < CALYPSO_TPU_RAM_SIZE / 2) ? s->tpu_ram[off / 2] : 0;
}

static void tpu_ram_write(void *o, hwaddr off, uint64_t v, unsigned sz)
{
    CalypsoTRX *s = o;
    if (off / 2 < CALYPSO_TPU_RAM_SIZE / 2) {
        s->tpu_ram[off / 2] = v;
    }
}

static const MemoryRegionOps tpu_ram_ops = {
    .read = tpu_ram_read,
    .write = tpu_ram_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static uint64_t tsp_read(void *o, hwaddr off, unsigned sz)
{
    CalypsoTRX *s = o;
    if (off == TSP_RX_REG) {
        return 0xFFFF;
    }
    return (off / 2 < CALYPSO_TSP_SIZE / 2) ? s->tsp_regs[off / 2] : 0;
}

static void tsp_write(void *o, hwaddr off, uint64_t v, unsigned sz)
{
    CalypsoTRX *s = o;
    if (off / 2 < CALYPSO_TSP_SIZE / 2) {
        s->tsp_regs[off / 2] = v;
    }
}

static const MemoryRegionOps tsp_ops = {
    .read = tsp_read,
    .write = tsp_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static uint64_t ulpd_read(void *o, hwaddr off, unsigned sz)
{
    CalypsoTRX *s = o;
    if (off >= 0x20 && off <= 0x40) {
        return 0;
    }
    switch (off) {
    case ULPD_SETUP_CLK13:
        return 0x2003;
    case ULPD_COUNTER_HI:
        s->ulpd_counter += 100;
        return (s->ulpd_counter >> 16) & 0xFFFF;
    case ULPD_COUNTER_LO:
        return s->ulpd_counter & 0xFFFF;
    case ULPD_GAUGING_CTRL:
        return 1;
    case ULPD_GSM_TIMER:
        return s->fn & 0xFFFF;
    default:
        return (off / 2 < CALYPSO_ULPD_SIZE / 2) ? s->ulpd_regs[off / 2] : 0;
    }
}

static void ulpd_write(void *o, hwaddr off, uint64_t v, unsigned sz)
{
    CalypsoTRX *s = o;
    if (off >= 0x20 && off <= 0x40) {
        return;
    }
    if (off / 2 < CALYPSO_ULPD_SIZE / 2) {
        s->ulpd_regs[off / 2] = v;
    }
}

static const MemoryRegionOps ulpd_ops = {
    .read = ulpd_read,
    .write = ulpd_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 2 },
    .impl = { .min_access_size = 1, .max_access_size = 2 },
};

static uint64_t sim_read(void *o, hwaddr off, unsigned sz)
{
    CalypsoTRX *s = o;
    return calypso_sim_reg_read(s->sim, off);
}

static void sim_write(void *o, hwaddr off, uint64_t v, unsigned sz)
{
    CalypsoTRX *s = o;
    calypso_sim_reg_write(s->sim, off, (uint16_t)v);
}

static const MemoryRegionOps sim_ops = {
    .read = sim_read,
    .write = sim_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 1, .max_access_size = 4 },
};

static void cpu_idle_park(void)
{
    CPUState *cs = first_cpu;
    if (!cs) {
        return;
    }
    uint64_t pc = (cs->cc && cs->cc->get_pc) ? cs->cc->get_pc(cs) : 0;
    if (pc < IDLE_PC_LO || pc >= IDLE_PC_HI) {
        return;
    }
    /* NO PARKING IN INTERRUPT CONTEXT. The IDLE_PC range (0x823000-0x826000)
     * contains l1a_l23_handler, mframe_schedule and the puts() of l1_sync:
     * code that also runs inside the frame IRQ and UART handlers (IRQ mode,
     * I bit set). With -d exec,nochain the ARM is 5 times slower (2 ms of CPU
     * per frame instead of 0.4) and is often there, in the middle of an ISR,
     * when the 1 ms pulse falls; halting it with IRQs masked would leave it
     * asleep until the next IRQ, the frame EOI would never come and the bridge
     * would wait up to 2.4 s. The real idle (main's while(1)) runs in SYS/SVC
     * mode with IRQs enabled: only that one is parked. */
    {
        CPUARMState *env = &ARM_CPU(cs)->env;
        uint32_t cpsr = cpsr_read(env);
        uint32_t mode = cpsr & CPSR_M;
        if ((cpsr & CPSR_I) || mode == ARM_CPU_MODE_IRQ || mode == ARM_CPU_MODE_FIQ ||
            mode == ARM_CPU_MODE_ABT || mode == ARM_CPU_MODE_UND) {
            return;
        }
    }
    cs->halted = 1;
    cpu_exit(cs);
}

/* ARM PARKED WHEN THE FIRMWARE HAS NOTHING TO DO. layer1's main() polls forever
 * (l1a_compl_execute, osmo_timers_update, sim_handler, l1a_l23_handler): on silicon that costs
 * nothing, here it burnt a host core. Every piece of work that loop serves is produced by an
 * interrupt (completions by l1s in the frame IRQ, the L23 queue by the UART IRQ, the SIM by its
 * IRQ, timer expiry by jiffies in the timer IRQ), and an interrupt wakes a halted CPU. So the CPU
 * is halted, in the vCPU thread between two TBs, when it is in l1a_compl_execute with nothing to
 * complete (entry, or its loop with the scheduled snapshot r7 at 0), IRQs enabled, and the three
 * sources empty. Addresses come from the firmware's symbols; an unknown firmware (code of
 * l1a_compl_execute not the expected one) is never parked. On by default, CALYPSO_ARM_VEILLE=0 turns
 * it off. A/B 2026-12-10 (--rom-free, host vocoder, call to 600, 30 s each): QEMU 73 % -> 41 % of a
 * core, c54x_exe 71 % -> 68 %, DSP frames > 4.62 ms ~130 -> ~86 per 1000, TICK gaps > 5.54 ms 1 -> 0
 * per 7000, 0 bad uplink block and RXQ 0/0 both ways. */
#define VEILLE_SCRUTE_NS   200000
static struct {
    uint32_t compl, l1s, l23q, sim_state, sim_len;
    int etat;                       /* 0 unchecked, 1 usable, -1 unknown firmware */
} fw;

void calypso_trx_fw_symbol(const char *nom, int info, uint64_t val, uint64_t taille)
{
    static const struct { const char *n; size_t off; } t[] = {
        { "l1a_compl_execute", offsetof(typeof(fw), compl) },
        { "l1s", offsetof(typeof(fw), l1s) },
        { "l23_rx_queue", offsetof(typeof(fw), l23q) },
        { "sim_state", offsetof(typeof(fw), sim_state) },
        { "sim_len", offsetof(typeof(fw), sim_len) },
    };
    for (size_t i = 0; i < ARRAY_SIZE(t); i++) {
        if (!strcmp(nom, t[i].n)) {
            *(uint32_t *)((char *)&fw + t[i].off) = (uint32_t)val;
        }
    }
}

static uint32_t fw_lit32(uint32_t a)
{
    uint32_t v = 0;
    cpu_physical_memory_read(a, &v, 4);
    return le32_to_cpu(v);
}

static bool fw_utilisable(void)
{
    if (!fw.etat) {
        /* ldr r7, [r5, #0xa70] (l1s.scheduled_compl) and the loop's ands r3, r7, r6, lsl r4 */
        bool ok = fw.compl && fw.l1s && fw.l23q && fw.sim_state && fw.sim_len &&
                  fw_lit32(fw.compl + 0x18) == 0xe5957a70 && fw_lit32(fw.compl + 0x28) == 0xe0173416;
        fw.etat = ok ? 1 : -1;
        if (!ok) {
            fprintf(stderr, "[trx] unknown firmware: the idle ARM is not parked\n");
        }
    }
    return fw.etat > 0;
}

static void arm_veille(CPUState *cs, run_on_cpu_data d)
{
    CPUARMState *env = &ARM_CPU(cs)->env;
    uint32_t pc = env->regs[15], cpsr = cpsr_read(env), mode = cpsr & CPSR_M;
    if (cs->halted || !fw_utilisable() || (cpsr & CPSR_I) ||
        (mode != ARM_CPU_MODE_SVC && mode != ARM_CPU_MODE_SYS && mode != ARM_CPU_MODE_USR)) {
        return;
    }
    if (!(pc == fw.compl || (pc >= fw.compl + 0x28 && pc < fw.compl + 0x48 && env->regs[7] == 0))) {
        return;
    }
    uint8_t etat_sim = 0;
    uint16_t lg_sim = 0;
    cpu_physical_memory_read(fw.sim_state, &etat_sim, 1);
    cpu_physical_memory_read(fw.sim_len, &lg_sim, 2);
    if (fw_lit32(fw.l1s + 0xa70) || fw_lit32(fw.l23q) != fw.l23q || etat_sim || lg_sim) {
        return;
    }
    cs->halted = 1;
    cpu_exit(cs);
}

static void veille_scrute(void *o)
{
    CalypsoTRX *s = o;
    if (first_cpu && !first_cpu->halted && fw.etat >= 0 && runstate_is_running()) {
        async_run_on_cpu(first_cpu, arm_veille, RUN_ON_CPU_NULL);
    }
    timer_mod_ns(s->veille_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + VEILLE_SCRUTE_NS);
}

static void calypso_trx_vm_state(void *opaque, bool running, RunState state)
{
    if (!running) {
        qemu_log_flush();
    }
}

static void frame_irq_lower(void *o)
{
    CalypsoTRX *s = o;
    qemu_irq_lower(s->irqs[CALYPSO_IRQ_TPU_FRAME]);
    calypso_l1_do_frame_tick();
    cpu_idle_park();
}

static void *wall_clock_loop(void *arg)
{
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    while (g_wall_running) {
        next.tv_nsec += GSM_TDMA_NS;
        while (next.tv_nsec >= 1000000000L) {
            next.tv_nsec -= 1000000000L;
            next.tv_sec += 1;
        }
        int rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);
        if (rc != 0 && rc != EINTR) {
            break;
        }
        __atomic_add_fetch(&g_wall_fn, 1, __ATOMIC_RELEASE);
    }
    return NULL;
}

/* CALYPSO_PONT_ARM_LOCK=1: see tdma_tick (wait for the ARM without forced GO). */
static bool pont_arm_lock(void)
{
    static int v = -1;
    if (v < 0) {
        const char *e = getenv("CALYPSO_PONT_ARM_LOCK");
        v = (e && *e == '1') ? 1 : 0;
    }
    return v == 1;
}

/* TICK.b: d_dsp_page plus the one-shot DSP frame interrupt bit, consumed here. */
static uint32_t pont_tick_b(CalypsoTRX *s)
{
    uint32_t b = s->dsp_page;
    bool arme = (s->tpu_regs[TPU_CTRL / 2] & TPU_CTRL_DSP_EN) &&
                !(s->tpu_regs[TPU_INT_CTRL / 2] & ICTRL_DSP_FRAME);
    if (arme) {
        b |= CALYPSO_PONT_TICK_IRQ_TRAME;
        tpu_dsp_en_consommer(s);
    }
    return b;
}

/* One TICK/DONE exchange with the external DSP: collect the previous frame's
 * DONE without blocking, then send this frame's TICK if the DSP is idle. */
static void pont_echange(CalypsoTRX *s)
{
    if (s->pont_fd < 0) {
        return;
    }
    bool libre = !s->pont_pending;
    if (s->pont_pending) {
        CalypsoPontMsg m;
        if (pont_recv(s, &m, 0) && m.type == PONT_DONE) {
            s->pont_pending = false;
            libre = true;
            s->pont_frames++;
            if (m.a & PONT_DONE_API_IRQ) {
                s->pont_api_irqs++;
                qemu_irq_raise(s->irqs[CALYPSO_IRQ_API]);
            }
        } else if (s->pont_fd >= 0) {
            if (++s->pont_timeouts == 1 || (s->pont_timeouts % 2170) == 0) {
                fprintf(stderr, "[trx] DSP bridge: DSP late, tick skipped "
                        "(fn=%u, %u skips, %" PRIu64 " frames played)\n",
                        s->fn, s->pont_timeouts, s->pont_frames);
            }
        }
    }
    /* [2026-09-20] DSP FRAME INTERRUPT = TPU_CTRL_DSP_EN, ONE-SHOT. The
     * firmware raises it in dsp_end_scenario() (tpu_dsp_frameirq_enable(),
     * set again on EVERY scenario) and never lowers it; the ROM never clears
     * d_task_md nor d_dsp_page, and l1_sync() only flips the write page on
     * frames carrying a DSP item. So a frame interrupt on every tick made the
     * ROM re-read the SAME page for 10+ frames: the FB task restarted at each
     * FCCH and the SB job never got the channel (0xaba4 dispatched, 0xb219
     * never reached, no 764-byte window). Bit 16 of TICK.b says whether the
     * ARM armed the interrupt since the last tick; DSP_EN is consumed here.
     * ICTRL_DSP_FRAME is active-low (tpu_frame_irq_en). */
    uint32_t b = s->dsp_page;
    if (libre) {
        b = pont_tick_b(s);
        if (s->deux_phases) {
            b |= CALYPSO_PONT_TICK_DEUX_PHASES;
        }
    }
    if (libre && s->dcch_a_dire) {
        s->dcch_a_dire = false;
        pont_send(s, PONT_DCCH, s->dcch_tn, (uint32_t)s->dcch_genre, s->dcch_ss);
    }
    if (libre && pont_send(s, PONT_TICK, s->fn, b, s->tpu_regs[TPU_OFFSET / 2])) {
        s->pont_pending = true;
    }
}

/* One DSP frame while the ARM waits for LEAD_READY (api_read): like pont_echange,
 * but WAITING for the DONE (20 ms at most), otherwise the ARM loop comes back
 * before the DSP has finished its frame and nothing advances. */
static void pont_boot_pas(CalypsoTRX *s)
{
    if (s->pont_fd < 0) {
        return;
    }
    if (!s->pont_pending) {
        pont_echange(s);                 /* sends the TICK */
    }
    if (s->pont_pending) {
        CalypsoPontMsg m;
        if (pont_recv(s, &m, 20) && m.type == PONT_DONE) {
            s->pont_pending = false;
            s->pont_frames++;
            if (m.a & PONT_DONE_API_IRQ) {
                s->pont_api_irqs++;
                qemu_irq_raise(s->irqs[CALYPSO_IRQ_API]);
            }
        }
    }
}

static bool arm_first(void)
{
    static int v = -1;
    if (v < 0) {
        const char *ls = getenv("CALYPSO_PONT_LOCKSTEP");
        const char *e = getenv("CALYPSO_PONT_ARM_FIRST");
        v = (ls && *ls == '1' && !(e && *e == '0')) ? 1 : 0;
    }
    return v;
}

/* Before the firmware enables the TPU (which starts tdma_tick) the external
 * DSP must already run: dsp_power_on() waits for its bootloader. This timer
 * does ONLY the DSP exchange - no TPU-frame IRQ, no sequencer, since the ARM
 * has not installed its vectors yet. It stops by itself once the real tick
 * takes over. */
static void pont_boot_tick(void *opaque)
{
    CalypsoTRX *s = opaque;
    if (s->tdma_running) {
        fprintf(stderr, "[trx] DSP bridge: the firmware TDMA takes over from the "
                "boot timer (%" PRIu64 " boot frames)\n", s->pont_frames);
        return;
    }
    if (runstate_is_running()) {
        pont_echange(s);
    }
    timer_mod_ns(s->pont_boot_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + GSM_TDMA_NS);
}

static void tdma_pacer(CalypsoTRX *s);

static void tdma_tick(void *opaque)
{
    CalypsoTRX *s = opaque;
    if (!runstate_is_running()) {
        timer_mod_ns(s->tdma_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + GSM_TDMA_NS);
        return;
    }
    /* [2026-09-21] ARM FIRST, phase 1: the frame IRQ of frame fn went to the
     * ARM; hand the frame to the DSP once l1_sync(fn) is over. Measured before
     * this: the DSP wrote the R page of burst N while the ARM was still
     * reading burst N-2 from it (prim_rx_nb.c "BURST ID 2!=0", "EMPTY"),
     * with a lag that drifted with the ARM's load. On silicon the ARM reads at
     * the frame start and the DSP writes after the burst, later in the frame. */
    if (s->tick_phase == 1) {
        if (!s->phase_a_recue) {
            CalypsoPontMsg m;
            if (pont_recv(s, &m, 0) && m.type == PONT_DONE) {
                pont_watch_phase_a(s, false);
                if (m.a & PONT_DONE_PHASE_A) {
                    s->phase_a_recue = true;
                } else {
                    /* single-phase DSP: this is the final DONE */
                    s->pont_pending = false; s->pont_frames++;
                    s->phase_a_recue = true; s->go_inutile = true;
                    if (m.a & PONT_DONE_API_IRQ) { s->pont_api_irqs++; qemu_irq_raise(s->irqs[CALYPSO_IRQ_API]); }
                }
            }
            if (s->phase_a_recue) {
                /* the ROM's ISR is over (page read, R page header written):
                 * now the ARM's frame, l1_sync(fn) */
                if (s->eoi_cible < calypso_inth_frame_eoi()) s->eoi_cible = calypso_inth_frame_eoi();
                s->eoi_cible += 1;
                calypso_timer_lost_frame_tick(s->fn);
                qemu_irq_raise(s->irqs[CALYPSO_IRQ_TPU_FRAME]);
                timer_mod_ns(s->frame_irq_timer,
                             qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + FRAME_IRQ_PULSE_NS);
            }
        }
        bool fini = s->phase_a_recue &&
                    (calypso_inth_frame_eoi() >= s->eoi_cible ||
                     calypso_inth_irq_masked(CALYPSO_IRQ_TPU_FRAME));
        /* DO NOT FORCE THE GO WHILE THE ARM HAS NOT SERVED THE FRAME IRQ.
         * Forcing the GO after 256 waits (74 ms) and realigning the EOI target
         * would make the ROM read a stale W page (a_a5fn of the previous frame)
         * and, with the frame IRQ lost (1 ms pulse, ARM busy with the UART), the
         * firmware's frame counter would slip by one for the rest of the channel.
         * The IRQ is latched in the INTH (calypso_inth.c); it is awaited up to
         * PONT_ATTENTES_LONG (~2.4 s) and long waits are traced. The lost wall
         * time costs BTS frames arriving too late at the BSP (radio losses),
         * not a TDMA slip. */
        if (!fini && s->eoi_attentes + 1 >= (unsigned)PONT_ATTENTES_MAX &&
            s->eoi_attentes + 1 < (unsigned)PONT_ATTENTES_MAX * 32 && s->phase_a_recue) {
            if (s->eoi_attentes + 1 == (unsigned)PONT_ATTENTES_MAX && ++s->eoi_longues <= 20) {
                fprintf(stderr, "[trx] DSP bridge: ARM l1_sync still not finished after 256 waits "
                        "(fn=%u, frame IRQ %s, EOI %" PRIu64 "/%" PRIu64 "): waiting instead of forcing GO\n",
                        s->fn, calypso_inth_irq_pending(CALYPSO_IRQ_TPU_FRAME) ? "PENDING" : "served",
                        calypso_inth_frame_eoi(), s->eoi_cible);
            }
            s->eoi_attentes++;
            if (g_uart_modem) {          /* the ARM may be waiting on the serial line: serve it */
                calypso_uart_poll_backend(g_uart_modem);
                calypso_uart_kick_rx(g_uart_modem);
            }
            if (g_uart_irda) {
                calypso_uart_poll_backend(g_uart_irda);
                calypso_uart_kick_rx(g_uart_irda);
            }
            timer_mod_ns(s->tdma_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + PONT_RETRY_NS);
            return;
        }
        /* CALYPSO_PONT_ATTENTE_TRACE=<n>: every wait of n retries or more (1 = 8), with what the ARM
         * and the interrupt controller were doing at the n-th (first 600). */
        {
            static int tr = -1; static unsigned n_tr; static int64_t t8;
            if (tr < 0) { const char *e = getenv("CALYPSO_PONT_ATTENTE_TRACE"); tr = e ? atoi(e) : 0; if (tr == 1) tr = 8; }
            if (tr && n_tr < 600) {
                if (!fini && s->eoi_attentes == (unsigned)tr) {
                    uint32_t lv, mk; unsigned sv, la; calypso_inth_etat(&lv, &mk, &sv, &la);
                    CPUARMState *env = &ARM_CPU(first_cpu)->env;
                    t8 = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
                    fprintf(stderr, "[attente] fn=%u essai seuil: IT_REG=%08x MASK=%08x en service=%u dernier=%u | pc=%08x lr=%08x cpsr=%08x halted=%d\n",
                            s->fn, lv, mk, sv, la, (uint32_t)env->regs[15], (uint32_t)env->regs[14],
                            (uint32_t)cpsr_read(env), (int)first_cpu->halted);
                }
                if (fini && s->eoi_attentes >= (unsigned)tr) {
                    n_tr++;
                    fprintf(stderr, "[attente] fn=%u fini apres %u essais (%.1f ms depuis le seuil)\n", s->fn, s->eoi_attentes,
                            (qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - t8) / 1e6);
                }
            }
        }
        if (fini && s->eoi_attentes >= (unsigned)PONT_ATTENTES_MAX && s->eoi_longues <= 20) {
            fprintf(stderr, "[trx] DSP bridge: l1_sync finished after %u waits (fn=%u)\n", s->eoi_attentes, s->fn);
        }
        if (!fini && ++s->eoi_attentes < (unsigned)PONT_ATTENTES_MAX) {
            if (g_uart_modem) {
                calypso_uart_poll_backend(g_uart_modem);
                calypso_uart_kick_rx(g_uart_modem);
            }
            if (g_uart_irda) {
                calypso_uart_poll_backend(g_uart_irda);
                calypso_uart_kick_rx(g_uart_irda);
            }
            timer_mod_ns(s->tdma_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + PONT_RETRY_NS);
            return;
        }
        /* CALYPSO_PONT_ARM_LOCK=1 (Magnetite): do not force the GO while the ARM has not
         * finished l1_sync. Forcing makes frames arrive faster than L1 processes them: the
         * L1 queue fills up (9/9), "IRQ write attempt to L1 queue failed" -> os_SystemError. */
        /* Bound: at startup (fn=3) the ARM takes the frame IRQ while l1_sync is not running
         * yet (EOI 2/3); without a bound the bridge would wait for the ARM and the ARM for
         * the DSP, forever. Beyond 64 x PONT_ATTENTES_MAX (~5 s) the GO goes out anyway. */
        /* No wait either while the ARM polls DOWNLOAD_STATUS (DSP restart by the firmware,
         * dsp_power_on): l1_sync is not running, waiting would only freeze the instance. */
        bool arm_relance_dsp = s->bl_lu_fn && (uint32_t)(s->fn + 1 - s->bl_lu_fn) <= 4;
        if (!fini && pont_arm_lock() && !arm_relance_dsp && s->eoi_attentes < (unsigned)PONT_ATTENTES_MAX * 64) {
            if (++s->eoi_attentes == (unsigned)PONT_ATTENTES_MAX * 64) {
                fprintf(stderr, "[trx] DSP bridge: CALYPSO_PONT_ARM_LOCK, l1_sync still not finished "
                        "(fn=%u, EOI %" PRIu64 "/%" PRIu64 "): GO forced\n",
                        s->fn, calypso_inth_frame_eoi(), s->eoi_cible);
            }
            timer_mod_ns(s->tdma_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + PONT_RETRY_NS);
            return;
        }
        if (!fini) {
            if (!s->phase_a_recue) {
                /* no ISR answer: give the ARM its frame anyway, do not stall */
                calypso_timer_lost_frame_tick(s->fn);
                qemu_irq_raise(s->irqs[CALYPSO_IRQ_TPU_FRAME]);
                timer_mod_ns(s->frame_irq_timer,
                             qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + FRAME_IRQ_PULSE_NS);
            }
            s->eoi_cible = calypso_inth_frame_eoi();   /* resync after a lost frame IRQ */
            if (++s->eoi_timeouts <= 20 || (s->eoi_timeouts % 2170) == 0) {
                fprintf(stderr, "[trx] DSP bridge: phase A %s, ARM l1_sync %s after 8192 waits "
                        "(fn=%u, %u times), GO sent anyway\n",
                        s->phase_a_recue ? "received" : "NOT received",
                        calypso_inth_frame_eoi() >= s->eoi_cible ? "finished" : "NOT finished",
                        s->fn, s->eoi_timeouts);
            }
        }
        pont_watch_phase_a(s, false);
        s->tick_phase = 0;
        if (!s->go_inutile) {
            pont_send(s, PONT_GO, s->fn, 0, 0);
        }
        tdma_pacer(s);
        return;
    }
    /* [2026-09-17] DSP LOCK-STEP (CALYPSO_PONT_LOCKSTEP=1): advance the frame
     * (fn + TPU-frame IT to the firmware) ONLY once the external DSP has
     * finished the previous one. Otherwise QEMU produces frames faster than
     * the DSP consumes them, ticks are skipped and the firmware frame counter
     * runs away (fn_offset ~600k): the three clocks (BTS/QEMU/firmware)
     * diverge and acquisition never locks. In lock-step firmware and DSP stay
     * on the SAME frame: coherent clocks, stable TOA, native lock possible. */
    if (s->pont && s->pont_fd >= 0 && s->pont_pending) {
        static int ls = -1;
        if (ls < 0) { const char *e = getenv("CALYPSO_PONT_LOCKSTEP"); ls = (e && *e=='1') ? 1 : 0; }
        if (ls) {
            CalypsoPontMsg m;
            if (pont_recv(s, &m, 0) && m.type == PONT_DONE) {
                s->pont_pending = false; s->pont_frames++;
                if (m.a & PONT_DONE_API_IRQ) { s->pont_api_irqs++; qemu_irq_raise(s->irqs[CALYPSO_IRQ_API]); }
            } else {
                /* DSP not ready yet: do not advance, retry soon.
                 * [2026-09-20] The UARTs are pumped by this tick (below) and
                 * do not depend on the DSP: keep serving them here, or the
                 * serial link only moves at the DSP's pace and osmocon's
                 * romload, which times out per block, stalls at 38-55 %. */
                if (g_uart_modem) {
                    calypso_uart_poll_backend(g_uart_modem);
                    calypso_uart_kick_rx(g_uart_modem);
                }
                if (g_uart_irda) {
                    calypso_uart_poll_backend(g_uart_irda);
                    calypso_uart_kick_rx(g_uart_irda);
                }
                timer_mod_ns(s->tdma_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + PONT_RETRY_NS);
                return;
            }
        }
    }
    {
        static int ls2 = -1;
        if (ls2 < 0) { const char *e = getenv("CALYPSO_PONT_LOCKSTEP"); ls2 = (e && *e=='1') ? 1 : 0; }
        if (s->pont && s->pont_fd >= 0 && ls2) {
            s->fn = (s->fn + 1) % GSM_HYPERFRAME;   /* DSP pace, not the wall clock */
        } else {
            uint32_t wfn = __atomic_load_n(&g_wall_fn, __ATOMIC_ACQUIRE);
            s->fn = (wfn ? wfn : s->fn + 1) % GSM_HYPERFRAME;
        }
    }

    /* [2026-09-19] WHO WRITES a_sch? Every writer on the DSP side has been
     * eliminated by measurement: the C54x core (instruction probe: 0 stores),
     * its internal DMA (probe: 0 transfers), the RX_FBFLAGS/POKE crutches
     * (witnesses silent), the gr-gsm L1 (disabled under CALYPSO_DSP_EXTERN),
     * PONT_CAN_SB (off). Only the ARM firmware is left, writing through the
     * shared mapping, which no DSP-side probe can see. a_sch[0] carries plain
     * numbers (0x1111, 0x1388) where only B_BLUD and B_SCH_CRC mean anything,
     * so name the ARM PC that puts them there. a_sch = R_PAGE + 0x1E (bytes),
     * i.e. api_ram words 0x37 (page 0) and 0x4b (page 1). */
    {
        static uint16_t prev[2]; static int first = 1; static unsigned n;
        if (s->api_ram) {
            uint16_t v0 = s->api_ram[0x37], v1 = s->api_ram[0x4b];
            if (!first && n < 40 && (v0 != prev[0] || v1 != prev[1])) {
                uint32_t pc = 0;
                if (first_cpu) {
                    ARMCPU *ac = ARM_CPU(first_cpu);
                    pc = ac->env.regs[15];
                }
                fprintf(stderr, "[trx] A_SCH fn=%u page0 %04x->%04x page1 %04x->%04x "
                        "PC_ARM=0x%08x\n", s->fn, prev[0], v0, prev[1], v1, pc);
                n++;
            }
            prev[0] = v0; prev[1] = v1; first = 0;
        }
    }

    calypso_tpu_sequencer_tick(s->fn);
    if (g_uart_modem) {
        calypso_uart_poll_backend(g_uart_modem);
        calypso_uart_kick_rx(g_uart_modem);
    }
    if (g_uart_irda) {
        calypso_uart_poll_backend(g_uart_irda);
        calypso_uart_kick_rx(g_uart_irda);
    }

    if (s->pont) {
        /* The C54x consumes d_task_ra / d_task_u itself (the firmware's
         * l1s_compl() re-runs dsp_api_memset() on the write page): do NOT
         * clear them here. */
        /* [2026-09-17] PIPELINE, NO WAIT. Waiting for DONE here held the
         * global lock for a whole DSP frame, ~26 ms for 64000 insn, and the
         * ARM vCPU, which needs that lock for every MMIO access, stopped
         * advancing (stuck in hwtimer_config). The DONE of frame N is now
         * collected at tick N+1 without blocking; if it is missing the DSP is
         * late and this tick is skipped for it. Cost: the API IRQ arrives one
         * frame later than with the internal DSP. */
        /* ARM FIRST: the TICK goes out now (phase A, the ROM's frame ISR),
         * the burst only after l1_sync(fn), with PONT_GO (phase B). */
        if (arm_first()) {
            s->deux_phases = true;
        }
        pont_echange(s);
        s->deux_phases = false;
    } else {
        *api_wp(s->dsp_page, WP_D_TASK_RA) = 0;
        *api_wp(s->dsp_page, WP_D_TASK_U) = 0;
    }

    if (s->pont && s->pont_fd >= 0 && arm_first() && s->pont_pending) {
        /* Two phases: the ARM frame IRQ waits for DONE|PHASE_A (the ROM's ISR
         * has read its page), then l1_sync(fn), then PONT_GO. The EOI target
         * is cumulative: one end of service per frame IRQ raised, so a lagging
         * l1_sync(N-1) cannot pass for l1_sync(N). Resynchronised on timeout. */
        s->eoi_attentes = 0;
        s->phase_a_recue = false;
        s->go_inutile = false;
        s->tick_phase = 1;
        if (pont_event_wake()) {
            pont_watch_phase_a(s, true);
        }
        /* Keep the retry timer for UART service and the existing timeouts. */
        timer_mod_ns(s->tdma_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + PONT_RETRY_NS);
        return;
    }
    /* Without an external DSP (Magnetite: no bridge), nobody clears
     * TPU_CTRL_DSP_EN: the l1_sync HISR would see "DSP IRQ pending" every frame
     * and log "MCU CPU overload" in a loop. Here the DSP is considered done
     * within the frame: the bit is acknowledged before the next frame. */
    if (s->pont_fd < 0) {
        tpu_dsp_en_consommer(s);
    }
    calypso_timer_lost_frame_tick(s->fn);
    qemu_irq_raise(s->irqs[CALYPSO_IRQ_TPU_FRAME]);
    timer_mod_ns(s->frame_irq_timer,
                 qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + FRAME_IRQ_PULSE_NS);
    tdma_pacer(s);
}

/* Next frame at the TDMA pace of the wall clock (or as soon as we are late). */
static void tdma_pacer(CalypsoTRX *s)
{
    static int64_t target;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (target == 0) {
        target = now;
    }
    target += GSM_TDMA_NS;
    /* CATCH UP INSTEAD OF SKIPPING A SLOT. Aligning the next TICK on the
     * wall-clock grid (`while (target <= now) target += GSM_TDMA_NS`) would
     * lose a whole frame for every 0.1 ms of lateness; in TCH (DSP ~4.8 ms on
     * some frames) one frame in four would slip (171 frames/s instead of
     * 216.7, speech at 40 frames/s for an ALSA at 50). Instead the next frame
     * starts right away and the lateness is caught up, within a limit of
     * CALYPSO_PACER_RATTRAPAGE frames of cumulated lateness (20 by default);
     * beyond that the target is realigned on now. 0 = strict grid. */
    static int rattrapage = -1;
    if (rattrapage < 0) {
        const char *e = getenv("CALYPSO_PACER_RATTRAPAGE");
        rattrapage = (e && *e) ? atoi(e) : 20;
    }
    if (rattrapage == 0) {
        while (target <= now) {
            target += GSM_TDMA_NS;
        }
    } else if (target < now - (int64_t)rattrapage * GSM_TDMA_NS) {
        target = now;
    }
    timer_mod_ns(s->tdma_timer, target);
}

static void tdma_start(CalypsoTRX *s)
{
    s->tdma_running = true;
    s->fn = 0;
    timer_mod_ns(s->tdma_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + GSM_TDMA_NS);
}

static void cpu_kick(void *o)
{
    CalypsoTRX *s = o;
    if (first_cpu) {
        cpu_exit(first_cpu);
    }
    qemu_notify_event();
    timer_mod_ns(s->kick_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + CPU_KICK_NS);
}

static void map_io(MemoryRegion *sysmem, MemoryRegion *mr, const MemoryRegionOps *ops,
                   void *opaque, const char *name, hwaddr base, uint64_t size)
{
    memory_region_init_io(mr, NULL, ops, opaque, name, size);
    memory_region_add_subregion(sysmem, base, mr);
}

void calypso_trx_init(MemoryRegion *sysmem, qemu_irq *irqs)
{
    CalypsoTRX *s = g_new0(CalypsoTRX, 1);
    g_trx = s;
    s->irqs = irqs;
    s->pont_fd = -1;

    /* The API window is page-aligned: the DSP's shm is mmap'ed over its first
     * 16 KB when the DSP joins, an anonymous page when it leaves (hot plug). */
    void *base = NULL;
    if (posix_memalign(&base, 4096, CALYPSO_API_SIZE) != 0) {
        fprintf(stderr, "[trx] posix_memalign\n");
        exit(1);
    }
    memset(base, 0, CALYPSO_API_SIZE);
    s->api_ram = base;
    const char *pont_spec = getenv("CALYPSO_DSP_EXTERN");
    if (pont_spec && *pont_spec && strcmp(pont_spec, "none") != 0) {
        s->pont_sock = g_strdup(strcmp(pont_spec, "1") == 0 ? CALYPSO_PONT_SOCK : pont_spec);
        pont_attach(s);
    }

    map_io(sysmem, &s->api_iomem, &api_ops, s, "calypso.dsp_api", CALYPSO_API_BASE,
           CALYPSO_API_SIZE);
    if (!s->pont) {
        api_emulated_bootloader(s);
    }    s->bl_booted = true;

    map_io(sysmem, &s->tpu_iomem, &tpu_ops, s, "calypso.tpu", CALYPSO_TPU_BASE,
           CALYPSO_TPU_SIZE);
    map_io(sysmem, &s->tpu_ram_iomem, &tpu_ram_ops, s, "calypso.tpu_ram",
           CALYPSO_TPU_RAM_BASE, CALYPSO_TPU_RAM_SIZE);
    map_io(sysmem, &s->tsp_iomem, &tsp_ops, s, "calypso.tsp", CALYPSO_TSP_BASE,
           CALYPSO_TSP_SIZE);
    map_io(sysmem, &s->ulpd_iomem, &ulpd_ops, s, "calypso.ulpd", CALYPSO_ULPD_BASE,
           CALYPSO_ULPD_SIZE);
    s->sim = calypso_sim_new(s->irqs[CALYPSO_IRQ_SIM]);
    map_io(sysmem, &s->sim_iomem, &sim_ops, s, "calypso.sim", CALYPSO_SIM_BASE,
           CALYPSO_SIM_SIZE);

    s->tdma_timer = timer_new_ns(QEMU_CLOCK_REALTIME, tdma_tick, s);
    /* -D is buffered (QEMU_LOG_BUFFERED): on every VM stop (Ctrl-C from the
     * gdb console, monitor "stop") the buffer is flushed so that the trace read
     * at that moment goes up to the last executed block. */
    qemu_add_vm_change_state_handler(calypso_trx_vm_state, s);
    s->frame_irq_timer = timer_new_ns(QEMU_CLOCK_VIRTUAL, frame_irq_lower, s);
    s->kick_timer = timer_new_ns(QEMU_CLOCK_REALTIME, cpu_kick, s);
    {
        const char *e = calypso_getenv("CALYPSO_ARM_VEILLE");
        if (!(e && *e == '0')) {
            s->veille_timer = timer_new_ns(QEMU_CLOCK_REALTIME, veille_scrute, s);
            timer_mod_ns(s->veille_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + VEILLE_SCRUTE_NS);
            fprintf(stderr, "[trx] the idle ARM is parked (CALYPSO_ARM_VEILLE=0 to keep it running)\n");
        }
    }
    timer_mod_ns(s->kick_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + CPU_KICK_NS);

    g_wall_running = true;
    pthread_create(&g_wall_thread, NULL, wall_clock_loop, NULL);
    pthread_setname_np(g_wall_thread, "cal-tdma-clock");

    if (s->pont) {
        fprintf(stderr, "[trx] DSP bridge: boot timer started (DSP exchange only, "
                "no TPU IRQ, until the firmware enables the TDMA)\n");
    }
    qemu_register_reset(calypso_trx_reset, s);
    if (s->pont_sock) {
        /* hot plug: the DSP may come, go and come back (pont_watch) */
        s->pont_watch_timer = timer_new_ns(QEMU_CLOCK_REALTIME, pont_watch, s);
        timer_mod_ns(s->pont_watch_timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) + 500 * 1000000LL);
    }
}
