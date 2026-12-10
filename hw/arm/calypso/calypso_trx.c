/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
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
    bool pont;
    bool pont_pending;
    int pont_fd;
    QEMUTimer *pont_boot_timer; /* clocks the DSP alone, before the firmware starts the TDMA */
    QEMUTimer *pont_watch_timer;/* hot plug: watches the DSP socket */
    char *pont_sock;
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
    /* ARM FIRST (lock-step): the TICK of frame N is handed to the DSP only once the firmware's
     * l1_sync(N) is over (INTH end of service of the frame IRQ). */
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

/* ── HOT PLUG of the external DSP ─────────────────────────── */
static void api_emulated_bootloader(CalypsoTRX *s)
{
    /* Initial state of the EMULATED bootloader. */
    s->api_ram[API_BL_STATUS / 2] = BL_STATUS_READY;
    s->api_ram[API_VERSION / 2] = API_VERSION_VALUE;
}

static void pont_boot_tick(void *opaque);

/* Try to join the DSP on s->pont_sock. */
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
        /* The frame exchange only reads the socket in some states: a DSP that died between two
         * reads would go unnoticed. */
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

/* ── Request reference of the IMMEDIATE ASSIGNMENT (DSP setup) ─────────── */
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

/* RA -> transmit frame pairing. */
/* calypso_dcch_tap.c has just learnt the mobile's dedicated channel. */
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
    if (woff != API_NDB + NDB_A_CD + 14) {
        return false;
    }

    /* a_cd: word 0 = status, the 23 L2 bytes start at word 3 (byte +6). */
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
        /* The ROM's RACH goes out at its own fn (c54x_exe tsp_tx, PONT_UL_RAW): the BTS reference
         * is already the one the firmware expects, nothing to rewrite. */
        static unsigned n;
        if (n++ < 20)
            fprintf(stderr, "[trx] IMM ASS ra=0x%02x: reference %u/%u/%u same as last_rach (fn=%u), nothing to rewrite\n",
                    d[7], t1p, t2, t3, memo);
    }
    return true;
}

static void pont_echange(CalypsoTRX *s);
static void pont_boot_pas(CalypsoTRX *s);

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
    if ((off == 0x001E || off == 0x0046) && size == 2 && calypso_twl3025_set_afc_dac) {
        calypso_twl3025_set_afc_dac((int16_t)(uint16_t)value);
    }

    /* The whole window, for the L1s that decode it (the C54x). */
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
        /* prim_rach.c:72 writes (uic|bsic)<<2 | ra<<8 just before setting d_task_ra. */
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
            /* With an external DSP this value is in fact BL_CMD_COPY_BLOCK (2): the real bootloader
             * consumes it, so leave API RAM alone. */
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
        /* Reset release: the boot ROM restarts at 0xff80, posts IDLE and parks at 0xb41c, ready for
         * the ARM COPY_BLOCKs. */
        /* The reset goes to c54x_exe asynchronously. */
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

static bool pont_arm_lock(void)
{
    static int v = -1;
    if (v < 0) {
        const char *e = getenv("CALYPSO_PONT_ARM_LOCK");
        v = (e && *e == '1') ? 1 : 0;
    }
    return v == 1;
}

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

/* One TICK/DONE exchange with the external DSP: collect the previous frame's DONE without blocking,
 * then send this frame's TICK if the DSP is idle. */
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
    /* DSP FRAME INTERRUPT = TPU_CTRL_DSP_EN, ONE-SHOT. */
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

/* Before the firmware enables the TPU (which starts tdma_tick) the external DSP must already run:
 * dsp_power_on() waits for its bootloader. */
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
    /* ARM FIRST, phase 1: the frame IRQ of frame fn went to the ARM; hand the frame to the DSP once
     * l1_sync(fn) is over. */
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
    if (s->pont && s->pont_fd >= 0 && s->pont_pending) {
        static int ls = -1;
        if (ls < 0) { const char *e = getenv("CALYPSO_PONT_LOCKSTEP"); ls = (e && *e=='1') ? 1 : 0; }
        if (ls) {
            CalypsoPontMsg m;
            if (pont_recv(s, &m, 0) && m.type == PONT_DONE) {
                s->pont_pending = false; s->pont_frames++;
                if (m.a & PONT_DONE_API_IRQ) { s->pont_api_irqs++; qemu_irq_raise(s->irqs[CALYPSO_IRQ_API]); }
            } else {
                /* DSP not ready yet: do not advance, retry soon. */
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

    /* WHO WRITES a_sch? */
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
        /* Two phases: the ARM frame IRQ waits for DONE|PHASE_A (the ROM's ISR has read its page),
         * then l1_sync(fn), then PONT_GO. */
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
    if (s->pont_fd < 0) {
        tpu_dsp_en_consommer(s);
    }
    calypso_timer_lost_frame_tick(s->fn);
    qemu_irq_raise(s->irqs[CALYPSO_IRQ_TPU_FRAME]);
    timer_mod_ns(s->frame_irq_timer,
                 qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL) + FRAME_IRQ_PULSE_NS);
    tdma_pacer(s);
}

static void tdma_pacer(CalypsoTRX *s)
{
    static int64_t target;
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (target == 0) {
        target = now;
    }
    target += GSM_TDMA_NS;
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

    /* The API window is page-aligned: the DSP's shm is mmap'ed over its first 16 KB when the DSP
     * joins, an anonymous page when it leaves (hot plug). */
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
