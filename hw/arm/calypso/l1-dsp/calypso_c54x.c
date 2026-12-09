/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * calypso_c54x.c - TMS320C54x core: init, reset, the c54x_run loop, public API.
 *
 * [2026-09-18] Split of a single 21475-line file, by role:
 *   calypso_c54x.c  init / reset / c54x_run loop / public API
 *   c54x_exec.c     c54x_exec_one and the instruction families
 *   c54x_decode.c   operand resolution (Smem/Lmem/Xmem), conditions
 *   c54x_mem.c      data and program memory, overlay, locks
 *   c54x_irq.c      IFR/IMR, frame interrupt, interrupts
 *   c54x_probes.c   probes and traces (diagnostics only)
 */
#include "c54x_internal.h"
#include "hw/arm/calypso/calypso_debug.h"

/* Provided by QEMU (calypso_trx.c, calypso_inth.c) or by the c54x_exe shims
 * (src/main.c). */
extern uint32_t calypso_trx_get_fn(void);
extern void calypso_inth_arm_ack(void);

int c54x_rapide = 0;

/* Switch of the pure probes, see c54x_internal.h. Resolved once; a caller
 * (main.c of c54x_exe, -vvvv) may have set it beforehand. */
int c54x_sondes = -1;
void c54x_sondes_resoudre(void)
{
    if (c54x_sondes >= 0) return;
    const char *d = calypso_getenv("CALYPSO_DEBUG");
    c54x_sondes = calypso_gate("CALYPSO_SONDES", (d && *d) ? 1 : 0);
}

/* ANNEAU-EXEC + dump on SP-CORRUPT (e.g. "SP-CORRUPT pc=0xeac9 op=0xe58b sp
 * 0x5ac0 -> 0x0004", PDROM 0xeac6 STM #0x2ba3,AR2 ; 0xeac8 RPT #16 ; 0xeac9
 * MVDD *AR2+,*AR5+). ALWAYS active, outside the probe switch: the ring costs
 * about ten writes per instruction, the dump only costs on SP-CORRUPT (first 3,
 * excluding the reset artefact at insn=0). One entry per PASS through the loop,
 * hence one per RPT iteration (the RPT redoes the whole loop head without
 * advancing the PC). State BEFORE the instruction, plus SP AFTER and "interrupt
 * taken". The lines contain "SP-CORRUPT": level 0 of verbosite.c, visible
 * without -v. Only writes the ring and stderr: changes nothing in the DSP. */
unsigned g_c54x_it_prises = 0;
typedef struct {
    uint32_t insn;
    uint16_t pc, op, sp, sp_apres, ar2, ar5, rpt_count, st0, ar3, ar4, brc;   /* st0: DP along the path */
    uint8_t  xpc, rpt, intm, it;
    uint16_t it_n;
} C54xAnneauExec;
#define C54X_ANNEAU_N 512   /* deep enough to trace back a whole routine ([imr0] probe) */
static C54xAnneauExec g_anneau_exec[C54X_ANNEAU_N];
static unsigned g_anneau_exec_idx = 0;

/* [imr0] probe (c54x_mem.c): the execution path leading to the IMR write, on stdout, one line
 * per distinct instruction (RPT/loop iterations folded). */
void c54x_anneau_vider_stdout(const char *etiquette, unsigned n_max)
{
    unsigned n = g_anneau_exec_idx < C54X_ANNEAU_N ? g_anneau_exec_idx : C54X_ANNEAU_N;
    if (n > n_max) n = n_max;
    uint16_t pc_prec = 0xffff; unsigned rep = 0;
    for (unsigned k = n; k >= 1; k--) {
        const C54xAnneauExec *e = &g_anneau_exec[(g_anneau_exec_idx - k) % C54X_ANNEAU_N];
        if (e->pc == pc_prec) { rep++; continue; }
        if (rep) printf("  [%s]        (x%u)\n", etiquette, rep + 1);
        rep = 0; pc_prec = e->pc;
        printf("  [%s] -%03u insn=%u xpc=%u pc=0x%04x op=0x%04x sp=%04x ar2=%04x ar3=%04x ar4=%04x ar5=%04x brc=%04x dp=%03x intm=%u it=%u\n",
               etiquette, k, e->insn, e->xpc, e->pc, e->op, e->sp, e->ar2, e->ar3, e->ar4, e->ar5, e->brc,
               e->st0 & 0x1ff, e->intm, e->it);
    }
    if (rep) printf("  [%s]        (x%u)\n", etiquette, rep + 1);
}

static void __attribute__((noinline, cold))
sp_corrupt_vidage(C54xState *s, uint16_t exec_pc, uint16_t sp_avant, int it_courante)
{
    fprintf(stderr, "[c54x] SP-CORRUPT-DUMP insn=%u exec_pc=0x%04x SP 0x%04x -> 0x%04x | "
            "IRQ taken in the current instruction: %s | IRQs taken in total=%u, "
            "last vec=%d at insn=%llu (fg_pc=0x%04x)\n",
            s->insn_count, exec_pc, sp_avant, s->sp, it_courante ? "YES" : "no",
            g_c54x_it_prises, g_last_intr_vec,
            (unsigned long long)g_last_intr_insn, g_last_intr_fg_pc);
    fprintf(stderr, "[c54x] SP-CORRUPT-DUMP AR0=%04x AR1=%04x AR2=%04x AR3=%04x AR4=%04x "
            "AR5=%04x AR6=%04x AR7=%04x BK=%04x SP=%04x ST0=%04x ST1=%04x INTM=%d "
            "IMR=%04x IFR=%04x XPC=%u PMST=%04x BRC=%u RSA=%04x REA=%04x rptb=%d "
            "rpt=%d/%u delay=%u\n",
            s->ar[0], s->ar[1], s->ar[2], s->ar[3], s->ar[4], s->ar[5], s->ar[6], s->ar[7],
            s->bk, s->sp, s->st0, s->st1, !!(s->st1 & ST1_INTM), s->imr, s->ifr,
            (unsigned)s->xpc, s->pmst, (unsigned)s->brc, s->rsa, s->rea,
            (int)s->rptb_active, (int)s->rpt_active, (unsigned)s->rpt_count,
            (unsigned)s->delay_slots);
    unsigned n = g_anneau_exec_idx < 64 ? g_anneau_exec_idx : 64;   /* the SP-CORRUPT dump keeps its 64 */
    for (unsigned k = n; k >= 1; k--) {
        const C54xAnneauExec *e = &g_anneau_exec[(g_anneau_exec_idx - k) % C54X_ANNEAU_N];
        fprintf(stderr, "[c54x] SP-CORRUPT-ANNEAU[-%02u] insn=%u pc=0x%04x op=0x%04x "
                "xpc=%u sp=%04x->%04x ar2=%04x ar5=%04x rpt=%u/%u intm=%u it=%u(n=%u)%s\n",
                k, e->insn, e->pc, e->op, e->xpc, e->sp, e->sp_apres, e->ar2, e->ar5,
                e->rpt, e->rpt_count, e->intm, e->it, e->it_n,
                (e->sp_apres != e->sp) ? "  <== SP changes here" : "");
    }
}

/* Fast-forward state kept outside the function: the resolution (getenv,
 * arming message) is in dsp_idle_ff_init(), called once, and
 * dsp_idle_fast_forward() is short enough to be inlined in the loop. */
static int     ff_enabled = -1;
static int     ff_n_ranges = 0;
static uint16_t ff_lo[DSP_IDLE_FF_MAX_RANGES];
static uint16_t ff_hi[DSP_IDLE_FF_MAX_RANGES];
static uint64_t ff_hits = 0;

static void __attribute__((noinline, cold)) dsp_idle_ff_init(void)
{
    {
        const char *e = calypso_getenv("CALYPSO_DSP_IDLE_FF");
        ff_enabled = (!e || *e != '0') ? 1 : 0;
        /* Defaults: two empirically observed dispatcher loops in the
         * stock layer1.highram.elf firmware:
         *   1) 0xe9ac..0xe9b7 — PROM1 mirror, init/SP-aware path
         *   2) 0xcc62..0xcc6f — PROM0 page 0, runtime mailbox poll loop
         * Override via CALYPSO_DSP_IDLE_RANGE="lo1:hi1,lo2:hi2,..."
         * (max 4 ranges). Each range is hex. Empty = use defaults. */
        const char *r = calypso_getenv("CALYPSO_DSP_IDLE_RANGE");
        if (r && *r) {
            const char *p = r;
            while (*p && ff_n_ranges < DSP_IDLE_FF_MAX_RANGES) {
                unsigned lo, hi;
                if (sscanf(p, "%x:%x", &lo, &hi) == 2 && lo <= hi &&
                    lo <= 0xFFFF && hi <= 0xFFFF) {
                    ff_lo[ff_n_ranges] = (uint16_t)lo;
                    ff_hi[ff_n_ranges] = (uint16_t)hi;
                    ff_n_ranges++;
                }
                while (*p && *p != ',') p++;
                if (*p == ',') p++;
            }
        }
        if (ff_n_ranges == 0) {
            ff_lo[0] = 0xe9ac; ff_hi[0] = 0xe9b7;
            ff_lo[1] = 0xcc62; ff_hi[1] = 0xcc6f;
            ff_n_ranges = 2;
        }
        char buf[160] = ""; int blen = 0;
        for (int i = 0; i < ff_n_ranges; i++) {
            blen += snprintf(buf + blen, sizeof(buf) - blen,
                             "%s0x%04x..0x%04x",
                             i ? "," : "", ff_lo[i], ff_hi[i]);
        }
        C54_LOG("DSP IDLE FF: %s, ranges=[%s]",
                ff_enabled ? "enabled" : "disabled", buf);
    }
}

static inline bool dsp_idle_fast_forward(C54xState *s, int *consumed_out)
{
    if (__builtin_expect(ff_enabled < 0, 0)) dsp_idle_ff_init();
    if (!ff_enabled) return false;
    bool in_range = false;
    for (int i = 0; i < ff_n_ranges; i++) {
        if (s->pc >= ff_lo[i] && s->pc <= ff_hi[i]) {
            in_range = true;
            break;
        }
    }
    if (!in_range) return false;

    /* Task slots in both write pages - DSP word addresses:
     *   page 0 : 0x0800 (d_task_d), 0x0802 (d_task_u),
     *            0x0804 (d_task_md), 0x0807 (d_task_ra)
     *   page 1 : 0x0814, 0x0816, 0x0818, 0x081B (offsets +0x14)
     */
    if (s->data[0x0800] | s->data[0x0802] | s->data[0x0804] | s->data[0x0807] |
        s->data[0x0814] | s->data[0x0816] | s->data[0x0818] | s->data[0x081B]) {
        return false;  /* something pending → exec normally */
    }
    /* Pending IRQ would also break us out of the dispatcher next iter. */
    if (!(s->st1 & ST1_INTM) && (s->ifr & s->imr)) {
        return false;
    }

    /* Fast-forward this dispatcher iteration.
     *
     * Cycle budget: a real C54x at 65 MHz gives 1 cycle = 15 ns. The
     * dispatcher body is ~8 instructions per pass (matches the 8 hot PCs
     * observed), so one pass = 8 cycles = 120 ns of DSP time. The caller caps
     * the fast-forward run length per c54x_run invocation so the skips never
     * overshoot the n_insns budget.
     *
     * Wall-clock alignment (CLK IND cadence) belongs to the TDMA timer in
     * calypso_trx.c, not to this function. */
    *consumed_out = 8;
    ff_hits++;
    if ((ff_hits & 0xFFFFFFu) == 0) {
        C54_LOG("DSP IDLE FF: %llu skips so far (PC=0x%04x SP=0x%04x)",
                (unsigned long long)ff_hits, s->pc, s->sp);
    }
    return true;
}

/* SP observability state for the CALYPSO_TRAP_OOR probe. Pure observation,
 * no PC whitelist: the SP clobber lives in legitimate code.
 *   - g_sp_trail[256] : SP changes with |delta| > 32 (scheduler reloads, large
 *     allocations); push/pop +-1 noise is skipped.
 *   - sp_low watermark : every new low, coalesced per PC on powers of ten.
 *     Catches both absolute reloads and push-drain runaway.
 *   - Each event records A_low, the candidate STL A,Smem source.
 *   - Halt at a fixed checkpoint (CALYPSO_TRAP_CHECKPOINT, default 4200000). */

struct c54x_g_sp_trail_s g_sp_trail[256];
unsigned g_sp_trail_idx = 0;

/* sp_low watermark, coalesced per PC */
uint16_t g_sp_low = 0xFFFF;
uint16_t g_sp_low_pc = 0xFFFF;
unsigned g_sp_low_hits_at_pc = 0;
unsigned g_sp_low_distinct_pcs = 0;

/* Per-PC SP-decrement histogram.
 *
 * Gated on the SP VALUE, not on insn_count. insn_count is inflated by the
 * idle fast-forward (which credits cycles without executing opcodes) and
 * jittered by external I/O (bridge/osmocon/BTS over UDP+PTY move the guest
 * instant at which a burst arrives), so an insn window is not reproducible
 * run to run.
 *
 * The histogram arms when SP falls below the plateau (default < 0x2000) and
 * stays armed until SP < 0x0100 (near underflow); inside that window every
 * SP decrement is counted per PC. The window auto-aligns on the descent
 * whatever the fast-forward and the external jitter do, and it excludes the
 * balanced PSHM/POP churn of the plateau, so a real leaker dominates
 * mechanically.
 *
 * Env overrides:
 *   CALYPSO_SP_HIST_ARM   (default 0x2000) - arm threshold
 *   CALYPSO_SP_HIST_DUMP  (default 0x0100) - dump threshold
 *
 * Covers every SP-write path (direct s->sp--, MMR_SP through the data_write
 * callback, IRQ push): they all go through the s->sp variable. */
SpDecEntry g_sp_dec_hist[SP_HIST_MAX];
unsigned   g_sp_dec_used = 0;
unsigned   g_sp_dec_total_events = 0;
uint16_t   g_sp_dec_arm_threshold = 0;
uint16_t   g_sp_dec_dump_threshold = 0;
int        g_sp_dec_enabled = -1;
int        g_sp_dec_armed = 0;
int        g_sp_dec_dumped = 0;
unsigned   g_sp_dec_arm_insn = 0;   /* insn at which we armed */;
uint16_t   g_sp_dec_arm_sp = 0;     /* SP value at arm */;

/* Raw SP ring buffer: per-iteration (insn, PC, SP, op) recorded at the top of
 * the run loop, unfiltered and unclassified. Two trigger modes.
 *
 * "bootstub" fires on the edge prev_pc outside [0x00,0x7F] -> s->pc inside it,
 * which captures the offending RET together with its SP and the popped word
 * mem[topgate_last_sp]. That discriminates two unrelated bugs:
 *   - valid SP (~0x3fbb) with mem[SP] == 0 : the return slot was overwritten
 *     by a stray write; fd28-fd2a is not involved.
 *   - SP outside the stack (~0x2bc0) : the 0xfd2a A=AR4 family, fixed in
 *     fd28-fd2a.
 * "floor" fires on the SP floor crossing, 600k insns later, already inside the
 * boot-stub spiral where pops wrap SP forward - too late to name the culprit.
 *
 * Env gates:
 *   CALYPSO_SP_RING=1          enable (default OFF, zero cost otherwise)
 *   CALYPSO_SP_RING_MAX=N      dumps per run (default 4)
 *   CALYPSO_SP_RING_TRIG=mode  floor|bootstub|both (default bootstub)
 *   CALYPSO_SP_RING_INSN_MIN=N skip the first N insns (default 1000000: the
 *                              firmware makes legitimate CALLs into the boot
 *                              stub 0x0000/0x0001 during init, and the first
 *                              one would burn the one-shot on a false
 *                              positive) */
SpRingEntry g_sp_ring[SP_RING_SZ];
unsigned    g_sp_ring_head = 0;
uint64_t    g_sp_ring_total = 0;
int         g_sp_ring_enabled = -1;
unsigned    g_sp_ring_dump_count = 0;
unsigned    g_sp_ring_dump_max = 0;
/* Trigger mode: 1 = floor-cross, 2 = bootstub-entry, 3 = both */
int         g_sp_ring_trig_mode = 0;
unsigned    g_sp_ring_insn_min  = 0;  /* skip first N insns (boot phase) */;

static void sp_ring_record(unsigned insn, uint16_t pc, uint16_t sp, uint16_t op)
{
    if (g_sp_ring_enabled <= 0) return;
    SpRingEntry *e = &g_sp_ring[g_sp_ring_head];
    e->insn = insn; e->pc = pc; e->sp = sp; e->op = op;
    g_sp_ring_head = (g_sp_ring_head + 1) & (SP_RING_SZ - 1);
    g_sp_ring_total++;
}

static void sp_ring_dump(const char *trig, unsigned insn_now, uint16_t sp_now)
{
    if (g_sp_ring_enabled <= 0) return;
    if (g_sp_ring_dump_max && g_sp_ring_dump_count >= g_sp_ring_dump_max) return;
    g_sp_ring_dump_count++;
    fprintf(stderr,
        "[c54x] SP-RING DUMP[%s] @insn=%u sp_now=0x%04x total_recorded=%llu "
        "dump#%u\n",
        trig, insn_now, sp_now,
        (unsigned long long)g_sp_ring_total, g_sp_ring_dump_count);
    unsigned n = (g_sp_ring_total < SP_RING_SZ)
                 ? (unsigned)g_sp_ring_total : SP_RING_SZ;
    unsigned start = (g_sp_ring_total < SP_RING_SZ) ? 0 : g_sp_ring_head;
    for (unsigned k = 0; k < n; k++) {
        unsigned idx = (start + k) & (SP_RING_SZ - 1);
        SpRingEntry *e = &g_sp_ring[idx];
        fprintf(stderr,
            "[c54x] SP-RING[%u] insn=%u PC=0x%04x SP=0x%04x op=0x%04x\n",
            k, e->insn, e->pc, e->sp, e->op);
    }
}

static void sp_ring_init_lazy(void)
{
    if (g_sp_ring_enabled >= 0) return;
    const char *e = cdbg_env("SP-RING");
    g_sp_ring_enabled = (e && *e == '1') ? 1 : 0;
    const char *m = calypso_getenv("CALYPSO_SP_RING_MAX");
    g_sp_ring_dump_max = (m && *m) ? (unsigned)strtoul(m, NULL, 0) : 4u;
    /* Default trigger is bootstub; floor-cross fires inside the spiral, too
     * late to name the offending RET. */
    const char *t = calypso_getenv("CALYPSO_SP_RING_TRIG");
    if (!t || !*t || !strcmp(t, "bootstub")) g_sp_ring_trig_mode = 2;
    else if (!strcmp(t, "floor"))            g_sp_ring_trig_mode = 1;
    else if (!strcmp(t, "both"))             g_sp_ring_trig_mode = 3;
    else                                     g_sp_ring_trig_mode = 2;
    const char *im = calypso_getenv("CALYPSO_SP_RING_INSN_MIN");
    g_sp_ring_insn_min = (im && *im) ? (unsigned)strtoul(im, NULL, 0) : 1000000u;
    if (g_sp_ring_enabled) {
        fprintf(stderr,
            "[c54x] SP-RING enabled, sz=%u, max_dumps=%u, trig=%s, "
            "insn_min=%u\n",
            SP_RING_SZ, g_sp_ring_dump_max,
            g_sp_ring_trig_mode == 1 ? "floor" :
            g_sp_ring_trig_mode == 2 ? "bootstub" :
            g_sp_ring_trig_mode == 3 ? "both" : "?",
            g_sp_ring_insn_min);
    }
}

/* Detect the edge where PC enters the boot-stub area [0x0000, 0x007F].
 * topgate_last_pc = PC of the insn just executed (the RET that branched)
 * cur_pc          = destination = popped return address
 * topgate_last_sp = SP before the RET pop
 * cur_sp          = SP after it (= topgate_last_sp + 1 for a 1-word return)
 * Dumps the verbose state plus the ring, to identify the corrupting RET.
 * Capped at one detailed dump per run: the first one holds the caller, later
 * fires are re-entries of the same spiral. */
int g_bootstub_dumped = 0;
static void sp_ring_check_bootstub_entry(C54xState *s,
                                         uint16_t prev_pc, uint16_t prev_op,
                                         uint16_t prev_sp, uint16_t cur_pc,
                                         uint16_t cur_sp, unsigned insn)
{
    if (g_sp_ring_enabled <= 0) return;
    if (!(g_sp_ring_trig_mode & 2)) return;
    if (g_bootstub_dumped) return;
    /* Skip the boot phase: the firmware makes legitimate CALLs into the boot
     * stub 0x0000-0x0001 during init (LDMM SP,B is documented). Without this
     * gate the first trigger fires at insn=145 and burns the one-shot. */
    if (insn < g_sp_ring_insn_min) return;
    int was_inside = (prev_pc <= 0x007F);
    int now_inside = (cur_pc  <= 0x007F);
    if (was_inside || !now_inside) return;

    g_bootstub_dumped = 1;
    uint16_t popped = s->data[prev_sp & 0xFFFF];
    uint16_t neighborhood[8];
    for (int k = 0; k < 8; k++) {
        neighborhood[k] = s->data[(uint16_t)(prev_sp + k) & 0xFFFF];
    }
    fprintf(stderr,
        "[c54x] BOOTSTUB-ENTRY caught @insn=%u\n"
        "[c54x]   prev_pc=0x%04x prev_op=0x%04x  (the RET site = corrupter)\n"
        "[c54x]   cur_pc=0x%04x  (destination, in bootstub)\n"
        "[c54x]   prev_sp=0x%04x  cur_sp=0x%04x  (delta=%+d)\n"
        "[c54x]   mem[prev_sp]=0x%04x  (= popped return addr, must equal cur_pc)\n"
        "[c54x]   AR0..7: %04x %04x %04x %04x %04x %04x %04x %04x  ARP=%d DP=%d\n"
        "[c54x]   ST0=0x%04x ST1=0x%04x INTM=%d XPC=%d\n"
        "[c54x]   stack neighborhood mem[prev_sp..+7]: %04x %04x %04x %04x %04x %04x %04x %04x\n",
        insn, prev_pc, prev_op, cur_pc,
        prev_sp, cur_sp, (int)cur_sp - (int)prev_sp,
        popped,
        s->ar[0], s->ar[1], s->ar[2], s->ar[3],
        s->ar[4], s->ar[5], s->ar[6], s->ar[7],
        arp(s), dp(s),
        s->st0, s->st1, !!(s->st1 & ST1_INTM), s->xpc,
        neighborhood[0], neighborhood[1], neighborhood[2], neighborhood[3],
        neighborhood[4], neighborhood[5], neighborhood[6], neighborhood[7]);

    /* Discriminator:
     *   valid SP (~0x3fbb observed) with popped == 0 -> the return slot was
     *     overwritten by a stray write; 0xfd2a is innocent.
     *   SP in a non-stack buffer (~0x2bc0 or similar) -> the 0xfd2a A=AR4
     *     family; fd28-fd2a is the fix. */
    int sp_in_valid_stack = (prev_sp >= 0x3000 && prev_sp <= 0x5FFF);
    int sp_in_buffer_area = (prev_sp >= 0x2000 && prev_sp <= 0x2FFF);

    sp_ring_dump("bootstub-entry", insn, cur_sp);
}

static void sp_hist_dump(const char *trig, unsigned insn_now, uint16_t sp_now)
{

    /* Top-K by dec_count (trickle leak). */
    for (unsigned k = 0; k < 20 && k < g_sp_dec_used; k++) {
        unsigned best = k;
        for (unsigned i = k + 1; i < g_sp_dec_used; i++) {
            if (g_sp_dec_hist[i].dec_count > g_sp_dec_hist[best].dec_count)
                best = i;
        }
        if (best != k) {
            SpDecEntry tmp = g_sp_dec_hist[k];
            g_sp_dec_hist[k] = g_sp_dec_hist[best];
            g_sp_dec_hist[best] = tmp;
        }
    }

    /* Top-K by |delta_sum| (single-event corrupter: one huge event). */
    for (unsigned k = 0; k < 10 && k < g_sp_dec_used; k++) {
        unsigned best = k;
        int32_t best_abs = g_sp_dec_hist[k].delta_sum < 0
                           ? -g_sp_dec_hist[k].delta_sum
                           :  g_sp_dec_hist[k].delta_sum;
        for (unsigned i = k + 1; i < g_sp_dec_used; i++) {
            int32_t a = g_sp_dec_hist[i].delta_sum < 0
                        ? -g_sp_dec_hist[i].delta_sum
                        :  g_sp_dec_hist[i].delta_sum;
            if (a > best_abs) { best = i; best_abs = a; }
        }
        if (best != k) {
            SpDecEntry tmp = g_sp_dec_hist[k];
            g_sp_dec_hist[k] = g_sp_dec_hist[best];
            g_sp_dec_hist[best] = tmp;
        }
    }
    g_sp_dec_dumped = 1;
}

static void sp_hist_account(uint16_t exec_pc, uint16_t exec_op,
                            uint16_t sp_before, uint16_t sp_now,
                            unsigned insn)
{
    if (g_sp_dec_enabled < 0) {
        const char *e_arm = calypso_getenv("CALYPSO_SP_HIST_ARM");
        const char *e_dump = calypso_getenv("CALYPSO_SP_HIST_DUMP");
        unsigned arm  = (e_arm  && *e_arm)  ? (unsigned)strtoul(e_arm,  NULL, 0) : 0x2000u;
        unsigned dump = (e_dump && *e_dump) ? (unsigned)strtoul(e_dump, NULL, 0) : 0x0100u;
        if (arm > 0xFFFF) arm = 0xFFFF;
        if (dump > 0xFFFF) dump = 0xFFFF;
        if (dump >= arm) dump = (arm > 0x100) ? (arm - 0x100) : 0;
        g_sp_dec_arm_threshold  = (uint16_t)arm;
        g_sp_dec_dump_threshold = (uint16_t)dump;
        g_sp_dec_enabled = calypso_debug_enabled("SP-HIST") ? 1 : 0;
        fprintf(stderr,
            "[c54x] SP-HIST gating SP-value : ARM<0x%04x DUMP<0x%04x\n",
            g_sp_dec_arm_threshold, g_sp_dec_dump_threshold);
    }
    if (!g_sp_dec_enabled) return;
    /* No one-shot freeze here: returning early once dumped would drop every
     * event after the first dump. Repeat dumps while SP stays under the
     * threshold are bounded by sp_ring_dump_max and by the top-of-loop edge
     * detection. */

    /* No (int16_t) cast on the delta: the signed wrap misclassified high->low
     * falls as pops. Plain int32 subtraction instead:
     *   0x9006 -> 0x0000 : delta = -36870 (descent captured)
     *   0xC000 -> 0x0000 : delta = -49152 (descent captured)
     * This does break the underflow wrap (0x2bc0 -> 0xfff8 = +52280, seen as
     * a pop), but the ring buffer, not this histogram, decides the kill; the
     * histogram only tracks trickle drift. */
    if (!g_sp_dec_armed) {
        int32_t first_check = (int32_t)sp_now - (int32_t)sp_before;
        if (first_check < 0) {
            g_sp_dec_armed = 1;
            g_sp_dec_arm_insn = insn;
            g_sp_dec_arm_sp = sp_now;
            fprintf(stderr,
                "[c54x] SP-HIST ARMED @insn=%u SP=0x%04x (sp_before=0x%04x delta=%d) "
                "pc=0x%04x op=0x%04x\n",
                insn, sp_now, sp_before, first_check, exec_pc, exec_op);
        } else {
            return;  /* no negative delta yet — wait */
        }
    }

    /* Record the event BEFORE the dump check, otherwise a single-event jump
     * that crosses the dump threshold in one instruction is lost. */
    int32_t delta = (int32_t)sp_now - (int32_t)sp_before;
    if (delta < 0) {
        g_sp_dec_total_events++;
        unsigned i;
        for (i = 0; i < g_sp_dec_used; i++) {
            if (g_sp_dec_hist[i].pc == exec_pc) break;
        }
        if (i == g_sp_dec_used) {
            if (g_sp_dec_used >= SP_HIST_MAX) {
                static int sat_log = 0;
                if (!sat_log) {
                    fprintf(stderr,
                        "[c54x] SP-HIST saturated (>%u distinct PCs) — "
                        "broaden if needed\n", SP_HIST_MAX);
                    sat_log = 1;
                }
            } else {
                g_sp_dec_hist[i].pc = exec_pc;
                g_sp_dec_hist[i].op_last = exec_op;
                g_sp_dec_hist[i].dec_count = 0;
                g_sp_dec_hist[i].delta_sum = 0;
                g_sp_dec_used++;
            }
        }
        if (i < g_sp_dec_used) {
            g_sp_dec_hist[i].op_last = exec_op;
            g_sp_dec_hist[i].dec_count++;
            g_sp_dec_hist[i].delta_sum += delta;
        }
        /* Log the first 10 events verbatim: for a single-event jump the
         * corrupter is among them (often the only entry in the histogram). */
        if (g_sp_dec_total_events <= 10) {
        }
    }

    /* Dump AFTER the accounting. Edge-triggered only: fire when SP crosses
     * below the floor (sp_before >= threshold && sp_now < threshold). Gated by
     * bit 0 of g_sp_ring_trig_mode; bootstub is the default because
     * floor-cross fires inside the spiral, too late. */
    if ((g_sp_ring_trig_mode & 1) &&
        sp_before >= g_sp_dec_dump_threshold &&
        sp_now    <  g_sp_dec_dump_threshold) {
        sp_ring_dump("sp-floor-cross", insn, sp_now);
        sp_hist_dump("sp-floor-cross", insn, sp_now);
    }
}

static void dsp_trap_dump(C54xState *s, uint16_t exec_pc, uint16_t exec_op,
                          uint16_t sp_before, const char *trig)
{
    for (int i = 16; i >= 1; i--)
        fprintf(stderr, " %04x", pc_ring[(pc_ring_idx - i) & 255]);
    fprintf(stderr, "\n[c54x] TRAP sp_low=0x%04x at last_pc=0x%04x hits_at_pc=%u distinct_pcs=%u\n",
            g_sp_low, g_sp_low_pc, g_sp_low_hits_at_pc, g_sp_low_distinct_pcs);
    /* SP-HIST dump (SP-windowed, independent of insn_count). */
    if (g_sp_dec_used > 0 && !g_sp_dec_dumped)
        sp_hist_dump("trap", s->insn_count, s->sp);
    fprintf(stderr, "[c54x] TRAP sp_trail[-256..-1] (|Δ|>32 only; insn old->new @pc op A_low):\n");
    for (int i = 256; i >= 1; i--) {
        unsigned k = (g_sp_trail_idx - i) & 255;
        if (g_sp_trail[k].insn == 0 && g_sp_trail[k].exec_pc == 0) continue;
        fprintf(stderr, "  %u  %04x->%04x  pc=%04x op=%04x A_low=%04x\n",
                g_sp_trail[k].insn, g_sp_trail[k].old_sp,
                g_sp_trail[k].new_sp, g_sp_trail[k].exec_pc,
                g_sp_trail[k].exec_op, g_sp_trail[k].a_low);
    }
    fprintf(stderr,
        "[c54x] TRAP regs A=%010llx B=%010llx T=%04x  "
        "AR0..7: %04x %04x %04x %04x %04x %04x %04x %04x  "
        "BK=%04x ARP=%d DP=%d  ST0=%04x ST1=%04x PMST=%04x  "
        "RSA=%04x REA=%04x BRC=%d  IFR=%04x IMR=%04x XPC=%d\n",
        (unsigned long long)(s->a & 0xFFFFFFFFFFULL),
        (unsigned long long)(s->b & 0xFFFFFFFFFFULL),
        s->t,
        s->ar[0], s->ar[1], s->ar[2], s->ar[3],
        s->ar[4], s->ar[5], s->ar[6], s->ar[7],
        s->bk, (s->st0 >> 13) & 7, s->st0 & 0x1FF,
        s->st0, s->st1, s->pmst,
        s->rsa, s->rea, s->brc, s->ifr, s->imr, s->xpc);
    fprintf(stderr,
        "[c54x] TRAP prog[exec_pc..+3]=%04x %04x %04x %04x  "
        "prog[next_pc..+3]=%04x %04x %04x %04x\n",
        s->prog[exec_pc], s->prog[(uint16_t)(exec_pc+1)],
        s->prog[(uint16_t)(exec_pc+2)], s->prog[(uint16_t)(exec_pc+3)],
        s->prog[s->pc], s->prog[(uint16_t)(s->pc+1)],
        s->prog[(uint16_t)(s->pc+2)], s->prog[(uint16_t)(s->pc+3)]);
}

int c54x_run(C54xState *s, int n_insns)
{
    int executed = 0;

    /* Run counter, used by the BOOT trace further down. */
    static int run_num = 0;
    run_num++;

    /* Head probes (one pass per call, but the bench and the replay call
     * c54x_run in slices of 1 to 64 instructions): all pure, behind the
     * switch. */
    if (__builtin_expect(c54x_sondes < 0, 0)) c54x_sondes_resoudre();
       /* C54X_SONDES : sondes de tete */

    while (executed < n_insns && s->running && !s->idle) {
        unsigned it_avant = g_c54x_it_prises;   /* ANNEAU-EXEC */
        /* Cold-reset redirect to the firmware entry point, off by default.
         * The PROM dump does not contain the Calypso silicon mask-ROM, which
         * on real hardware runs at reset, sets SP=0x5AC8 plus the MMRs and
         * jumps to the firmware entry PROM0[0x7120] (prog[0x7120]=0x7718
         * STM #lk,SP, prog[0x7121]=0x5ac8). The SP==0x1100 gate restricts this
         * to the cold reset (the silicon reset value): once 0x7120 has set
         * SP=0x5AC8 the condition no longer holds, so the later sequential
         * firmware walks through 0xff80 are not hijacked (see SOFT-RESET-TRIG
         * below, insn > 100k).
         *
         * @BEQUILLE - REDIR_LEGACY  (CALYPSO_REDIR_LEGACY, EXISTS, default OFF)
         *   masks   : the real reset vector 0xff80 -> 0xb410, diverted to stand in
         *             for the TI mask-ROM missing from the dump.
         *   remove  : as soon as the real reset handler 0xb410 sets SP=0x5AC8 itself
         *             (STM #0x5AC8,SP decoded correctly) and the boot runs through
         *             without over-pop - that is the bug to trace, not to bypass.
         *   note    : owns INITTAB and REDIR7000; mutually exclusive with
         *             MASKROM_INIT.
         */
        static int redir_legacy = -1;
        if (redir_legacy < 0) redir_legacy = calypso_gate("CALYPSO_REDIR_LEGACY", 0);
        if (redir_legacy && s->pc == 0xFF80 && s->sp == 0x1100) {
            static int redirect_log;
            /* @BEQUILLE - REDIR7000  (CALYPSO_REDIR7000, EXISTS, default OFF)
             *   masks   : the init of the BACC-A tables (d[0x4c5b]/d[0x3fe1]) that entry
             *             point 0x7120 assumes is already done; redirects the reset to
             *             0x7000, which runs the full init (tables plus A), so BACC A
             *             reaches the real firmware entry instead of A=0 -> boot stub.
             *   remove  : same condition as INITTAB (table populated by the firmware path).
             *   note    : nested inside REDIR_LEGACY, and overridden by INITTAB (else if).
             */
            static int redir7000 = -1;
            if (redir7000 < 0) redir7000 = calypso_gate("CALYPSO_REDIR7000", 0);
            if (redirect_log < 3) {
                C54_LOG("SILICON-BOOT-REDIRECT PC=0xFF80 SP=0x1100 → 0x%04x%s",
                        redir7000 ? 0x7000 : 0x7120,
                        redir7000 ? " (REDIR7000: SP=0x5AC8 + full A-tables init)" : "");
                redirect_log++;
            }
            /* @BEQUILLE - INITTAB  (CALYPSO_INITTAB, EXISTS, default OFF)
             *   masks   : the absence of the TI mask-ROM that populates the task handler
             *             table 0x4c24-0x4c5d at reset; without it 0x7120 does
             *             BACC d[0x4c5b] = null. Sets SP, pushes 0x7120 as return address
             *             and jumps to the table init 0xc704, which fills
             *             data[0x4c24-0x4c5d] and returns into the normal boot.
             *   remove  : as soon as the table is populated by a firmware path (0xc704
             *             reached natively after the 0x8869 clear) - INSTALL-TRACE probe
             *             shows d[4c5c] != 0.
             *   note    : never evaluated unless CALYPSO_REDIR_LEGACY is set.
             */
            static int inittab = -1;
            if (inittab < 0) inittab = calypso_gate("CALYPSO_INITTAB", 0);
            if (inittab) {
                s->sp = 0x5AC8;
                s->sp--; s->data[s->sp] = 0x7120;   /* return = normal boot */
                s->pc = 0xc704;                       /* run table init -> RET 0x7120 */
            } else if (redir7000) { s->sp = 0x5AC8; s->pc = 0x7000; }
            else s->pc = 0x7120;
        }
        /* Mask-ROM table init, mutually exclusive with redir_legacy (which
         * already handles 0xff80). */
        if (!redir_legacy && s->pc == 0xFF80 && s->sp == 0x1100) {
            /* @BEQUILLE - MASKROM_INIT  (CALYPSO_MASKROM_INIT, EXISTS, default OFF)
             *   masks   : same as INITTAB - the missing TI mask-ROM that sets SP=0x5AC8
             *             and populates the task handler table (0x4c04-0x4c5d) at cold
             *             reset. Without it the table is zero after the RPTB clear at
             *             0x8869, entry 0x7120 does BACC d[0x4c5b] = null, and
             *             0x7025/0xd247/0xc8e9/corr never run. Pushes 0xb410 as return
             *             address and jumps to 0xc704 (absolute addressing, so it works
             *             with AR/DP still uninitialised).
             *   remove  : same condition as INITTAB (table populated by a firmware path).
             */
            static int mrti = -1;
            if (mrti < 0) mrti = calypso_gate("CALYPSO_MASKROM_INIT", 0);   /* opt-in: forcing the boot op derails from a cold state; kept for A/B */
            if (mrti) {
                static int mrti_log = 0;
                if (mrti_log < 2) { mrti_log++;
                    fprintf(stderr, "[c54x] MASK-ROM-INIT: cold-reset SP=0x5AC8, run table-init 0xc704 (RET 0xb410) insn=%u\n", s->insn_count); }
                s->sp = 0x5AC8;
                s->sp--; s->data[s->sp] = 0x7120;   /* return = firmware entry (BACC d[0x4c5b] populated) */
                s->pc = 0xc704;                       /* fill handler table -> RET 0x7120 -> operational */
            }
        }
        if (s->pc == 0xb3e4) {
            /* @BEQUILLE - D247  (CALYPSO_D247, EXISTS, default OFF)
             *   masks   : the absence of the TI mask-ROM bootstrap that, on silicon,
             *             calls the operational subsystem 0xd247 (install handler table
             *             0xc704, TDMA slots 0xc867, vectors). In QEMU 0xd247 has one
             *             native caller, PROM0 0x7102, in a block never reached on a cold
             *             boot; without it d[0x4c5c]=0 and d[0x3f6b]=0xd294 (RET no-op),
             *             so FB acquisition is a no-op and d[3f70] never reaches 2. Pushes
             *             the return address and diverts the PC, once, at the boot-init
             *             terminal 0xb3e4 (SP=0x5AC8, cells seeded; RET @0xd25f comes
             *             back to 0xb3e4).
             *   remove  : as soon as the native calling block 0x70ce-0x7106 is reached
             *             (D247-TRACE shows site 0x7102 non-zero), or as soon as the table
             *             d[4c5c] is populated by the firmware path.
             */
            static int _d247 = -1;
            if (_d247 < 0) _d247 = calypso_gate("CALYPSO_D247", 0);   /* opt-in OFF: the bootstrap does reach 0xc6a5 (coefficient init) but loops on an empty source. Kept for A/B */
            static int _d247_done = 0;
            if (_d247 && !_d247_done) {
                _d247_done = 1;
                fprintf(stderr, "[c54x] BOOTSTRAP-D247 @0xb3e4 : run 0xd247 (install table+slots+vec) insn=%u SP=0x%04x\n", s->insn_count, s->sp);
                s->sp--; s->data[s->sp] = 0xb3e4;   /* return = boot-init terminal */
                s->pc = 0xd247;
            }
        }
        if (s->pc == 0x886a && s->data[0x4c5c] == 0) {
            /* @BEQUILLE - REPOPULATE  (CALYPSO_REPOPULATE, EXISTS, default OFF)
             *   masks   : the RPTB memset 0x8866-0x886a wipes the handler table after it
             *             was populated (insn ~19793, well after insn 92) and the firmware
             *             never calls 0xc704 again; the real firmware order is
             *             clear -> populate. At the clear's RET (0x886a), when the table is
             *             empty, the PC is diverted to 0xc704, whose own RET @0xc826 pops
             *             the same return address - so it self-heals on every clear.
             *   remove  : as soon as 0xc704 is reached AFTER the clear by the native flow
             *             (D247-TRACE: d[4c41]/d[4c46] non-zero at end of boot).
             */
            static int mrti2 = -1;
            if (mrti2 < 0) mrti2 = calypso_gate("CALYPSO_REPOPULATE", 0);   /* opt-in OFF: populating 0x4c5c does NOT unblock FB acquisition (measured: fb0_att stays 0). Kept for A/B */
            if (mrti2) {
                static int rlg = 0;
                if (rlg < 3) { rlg++;
                    fprintf(stderr, "[c54x] TABLE-REPOPULATE @0x886a (clear wiped the table) -> run 0xc704 insn=%u\n", s->insn_count); }
                s->pc = 0xc704;
            }
        }
        /* Pure probes D247-TRACE .. PROM3-VISIT, behind the switch (none of
         * them writes the DSP state). */
           /* C54X_SONDES : D247-TRACE .. PROM3-VISIT */
        /* Top-of-loop SP chokepoint. The end-of-loop SP hook is bypassed by
         * every instruction that exits early (goto unimpl, return, continue, a
         * handler that leaves the dispatch chain): the SP write happens but is
         * never accounted. Measured: 61 events captured against an expected
         * descent of 11k+ words.
         *
         * Reading s->sp here, at a mandatory pass-through point, and comparing
         * it with the previous iteration's value is bypass-proof by
         * construction - it watches the VALUE at a chokepoint, not the write
         * sites. The statics persist across c54x_run calls. */
           /* !c54x_rapide */

        /* DSP idle fast-forward — see dsp_idle_fast_forward() comment.
         * Skips MAC simulation when DSP is in its empty-task-slot
         * polling loop, returning host CPU to the rest of QEMU. */
        {
            int ff_cyc;
            if (dsp_idle_fast_forward(s, &ff_cyc)) {
                s->cycles    += ff_cyc;
                s->insn_count += ff_cyc;
                executed     += ff_cyc;
                continue;
            }
        }

        /* Replay any interrupt that fired while INTM=1.
         * c54x_interrupt_ex sets IFR but does nothing else when INTM=1;
         * the real C54x re-evaluates pending interrupts every cycle, so
         * as soon as INTM clears (via RETE or RSBX INTM) a pending
         * BRINT0/TINT0/... must dispatch. Without this, a BRINT0 that
         * arrived inside another ISR is lost and the FB correlator never
         * receives its I/Q samples (d_fb_det stays 0). */
        if (!(s->st1 & ST1_INTM)) {
            uint16_t pending = s->ifr & s->imr;
            if (pending) {
                int imr_bit = __builtin_ctz(pending);
                int vec = imr_bit + 16;
                c54x_ifr_clear(s, (uint16_t)(1 << imr_bit), "vector-ex");
                s->sp--;
                data_write(s, s->sp, s->pc);
                /* A C54x interrupt is a far transition: save XPC
                 * unconditionally and force page 0 for the vector fetch.
                 * Fetching the vector through the live XPC reads the wrong
                 * page. */
                s->sp--;
                data_write(s, s->sp, s->xpc);
                s->st1 |= ST1_INTM;
                /* Set g_last_intr_* here too, otherwise the HIGHVEC and DISP
                 * probes miss replayed interrupts. fg_pc is captured BEFORE
                 * s->pc is overwritten by the vector. */
                g_last_intr_insn = s->insn_count; g_last_intr_vec = vec; { extern uint16_t g_piege_pile_sp; extern int g_piege_pile_on; if (!g_piege_pile_on) { g_piege_pile_sp = (uint16_t)(s->sp + 2); g_piege_pile_on = 1; } }
                g_last_intr_fg_pc = (uint16_t)s->pc; g_last_intr_fg_dp = dp(s);
                g_c54x_it_prises++;   /* [2026-09-23] diagnostic ANNEAU-EXEC */
                s->xpc = 0;
                uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
                s->pc = (iptr * 0x80) + vec * 4;
                static int pending_log = 0;
                if (pending_log < 20) {
                    C54_LOG("PENDING IRQ replay vec=%d bit=%d PC->0x%04x SP=0x%04x insn=%u",
                            vec, imr_bit, s->pc, s->sp, s->insn_count);
                    pending_log++;
                }
            }
        }

        /* Record PC in ring buffer */
        pc_ring[pc_ring_idx & 255] = s->pc;
        pc_ring_idx++;

        /* [2026-09-23] Sondes pures HIT-b906 .. HOT-OPS (INTM-TRANS, SP-WATCH,
         * SP-DRAIN, CALLSITE, XPC-WR, AR2-WR, histogrammes de PC, ...). */
           /* C54X_SONDES : HIT-b906 .. HOT-OPS */

        /* Track SP changes inside RPTB loops */
        uint16_t sp_before = s->sp;
        /* Snapshot for the transfer ring, the A-write ring and the NOP-region
         * guard. pre_op only serves the !c54x_rapide block at the end of the
         * loop: no prog_fetch when that block is off. Under C54X_SONDES it is
         * kept, so that the OVLY-SCRATCH arming message (first call of
         * c54x_ovly_bas) comes out at the same place. */
        uint16_t pre_pc  = s->pc;
        uint8_t  pre_xpc = s->xpc & 0x3;
        uint16_t pre_op  = (c54x_rapide && !C54X_SONDES) ? 0 : prog_fetch(s, s->pc);
        int64_t  pre_a   = s->a;

        /* [2026-09-23] Sondes pures EB04 .. BOOT trace, derriere l'interrupteur. */
           /* C54X_SONDES : EB04 .. BOOT trace */

        /* Execute the instruction. */
        int consumed;
        uint16_t exec_pc = s->pc;
        /* [2026-09-23] Sondes pures FIRS-BANK, CORR-SLIDE, TERMINAL-DISP. */
           /* C54X_SONDES : FIRS-BANK .. TERMINAL-DISP */
        /* OVLY-TRACE: the frame handler 0x013b..0x0160 (DARAM overlay) derails
         * at the RET in 0x0157 with an empty stack. Traces pc/op/sp of the
         * first pass and dumps the overlay contents, to locate the imbalance
         * (a PSHM with no matching POPM, or a branch wrongly taken before the
         * POPMs). One-shot, one frame.
         * The probe (OVLY-DUMP / OVLY-TRACE) is behind the switch; the
         * TEST_3FCD crutch it contains stays active. */
        if (exec_pc >= 0x0100 && exec_pc <= 0x0160) {
            static unsigned ot = 0; static int dumped = 0;
            if (exec_pc == 0x0154) {
                /* @BEQUILLE - TEST_3FCD  (CALYPSO_TEST_3FCD, EXISTS, default OFF)
                 *   masks   : data[0x3fcd], the address the RET @0x0157 pops, is never
                 *             written; the firmware installs a handler in the neighbouring
                 *             cell data[0x3fce] (= 0xdf82). At the PSHD (0x0154) one is
                 *             derived from the other, which tests whether 0xdf82 is the
                 *             right target, i.e. whether the overlay vector table sits at
                 *             the wrong offset.
                 *   remove  : as soon as the overlay vector table is installed at the right
                 *             offset (data[0x3fcd] non-zero without forcing), or at once if
                 *             FIX_3FCD (same cell, PC 0x013b) is kept as the single
                 *             mechanism.
                 */
                static int t3 = -1;
                if (t3 < 0) t3 = calypso_gate("CALYPSO_TEST_3FCD", 0);
                if (t3 && s->data[0x3fcd] == 0 && s->data[0x3fce] != 0) {
                    static unsigned tn3 = 0;
                    if (tn3++ < 4)
                        fprintf(stderr, "[c54x] TEST-3FCD: data[0x3fcd] 0x0000 -> 0x%04x (=data[0x3fce]) insn=%u\n",
                                s->data[0x3fce], s->insn_count);
                    s->data[0x3fcd] = s->data[0x3fce];
                }
            }
            if (C54X_SONDES && ot++ < 90)
                fprintf(stderr, "[c54x] OVLY-TRACE pc=0x%04x op=0x%04x sp=0x%04x A=0x%06llx insn=%u\n",
                        exec_pc, prog_fetch(s, exec_pc), s->sp,
                        (unsigned long long)(s->a & 0xFFFFFFULL), s->insn_count);
        }
        if (exec_pc == 0xa4e4) {
            /* @BEQUILLE - INIT_435B (+ SEED_52FD)  (CALYPSO_INIT_435B_OFF=0 => ACTIVE;
             *              CALYPSO_SEED_52FD picks the value; the four .env profiles set 0)
             *   masks   : the DSP boot's initialisation of the shadow IMR data[0x435b].
             *             Task handlers OR and AND bits into that cell (the correlator at
             *             0xbd3c does ORM 0x10, and so on) and the go-live state machine
             *             0xa501/0xa582 propagates it into IMR. Nothing ever writes it here
             *             (STATE435B-WR stays empty), so IMR ends up 0 and the machine
             *             deadlocks. Injects 0x52ed, or 0x52fd under SEED_52FD, at
             *             exec_pc == 0xa4e4.
             *   remove  : when a firmware write to 0x435b is observed before 0xa4e4.
             *   TRAP    : the name says _OFF, but "=0" ENABLES it.
             */
            static int i435 = -1;
            if (i435 < 0) { const char *_e435 = calypso_getenv("CALYPSO_INIT_435B_OFF"); i435 = (_e435 && atoi(_e435)) ? 0 : 1; }  /* gate tests the VALUE: OFF=0 means active */
            if (i435 && s->data[0x435b] == 0) {
                static unsigned in = 0;
                if (in++ < 4)
                    fprintf(stderr, "[c54x] INIT-435B: data[0x435b] 0x0000 -> 0x52ed (IMR reset mask WITHOUT bit4/clobber) insn=%u\n", s->insn_count);
                s->data[0x435b] = calypso_getenv("CALYPSO_SEED_52FD") ? 0x52fd : 0x52ed;   /* default 0x52ed: without bit 4 (TINT), which avoids the firmware clobber at 0xa509 that strips bit 12 (frame). 0x52fd sets bit 4 and breaks the frame, which shows the firmware does not use TINT0 */
            }
        }
        /* Pure probes SM-TRACE .. A4CD-BC (including CALA-WIDE, which does a
         * prog_fetch on every PROM0 instruction). */
           /* C54X_SONDES : SM-TRACE .. A4CD-BC */
        if (exec_pc == 0xb40f) {
            /* @BEQUILLE - MASKROM_GOLIVE  (CALYPSO_MASKROM_GOLIVE, EXISTS, default OFF)
             *   masks   : the launch vector mem[0x5ac8] at the stack base, pre-loaded on
             *             silicon by a mask-ROM absent from the dump. At 0, the RET of the
             *             idle BACC jumps to PC=0 (storm). The value is derived, not
             *             invented: mem[0x5ac8] = data[0x43c0], the go-live pointer the
             *             firmware itself wrote (0xa4c7 = ORM #0x3000,IMR, which arms the
             *             IMR).
             *   remove  : ALREADY REDUNDANT - the LD #k8u decode fix kills the storm
             *             natively (the stray << 16 set AR7 to 0x4387, idle, instead of
             *             0x43c0, go-live). This is now only an A/B guard; drop it.
             */
            static int mrg = -1;
            if (mrg < 0) mrg = calypso_gate("CALYPSO_MASKROM_GOLIVE", 0);
            if (mrg && s->data[0x5ac8] == 0 && s->data[0x43c0] != 0) {
                static unsigned mgn = 0;
                if (mgn++ < 4)
                    fprintf(stderr, "[c54x] MASKROM-GOLIVE: mem[0x5ac8] 0x0000 -> 0x%04x "
                            "(=data[0x43c0], firmware go-live pointer) insn=%u\n",
                            s->data[0x43c0], s->insn_count);
                s->data[0x5ac8] = s->data[0x43c0];
            }
        }
        uint16_t exec_op = prog_fetch(s, s->pc);
        /* AR5-BAS: in a call, 0xeac9 `MVDD *AR2+,*AR5+` (under RPT #16) can
         * overwrite SP (SP-CORRUPT sp 0x5ac0 -> 0x0004) when AR5 points at the
         * MMRs. AR5 comes from the caller (PDROM 0xe88d..0xe8a9: MVDM 0x2d0d,AR5
         * then CALLD 0xea0c, MAR *+AR5(lk) in the delay slot). The state is
         * captured BEFORE execution, when AR5 is aberrant. */
        if (exec_pc == 0xeac9 && s->ar[5] < 0x0100) {
            static unsigned ar5b_n = 0;
            if (ar5b_n++ < 8) {
                uint16_t sp = s->sp;
                fprintf(stderr,
                    "[c54x] AR5-LOW pc=0xeac9 insn=%u AR0=%04x AR1=%04x AR2=%04x AR3=%04x "
                    "AR4=%04x AR5=%04x AR6=%04x AR7=%04x BK=%04x SP=%04x "
                    "stack=%04x %04x %04x %04x data[2d0d]=%04x rpt=%d/%u XPC=%u\n",
                    s->insn_count, s->ar[0], s->ar[1], s->ar[2], s->ar[3],
                    s->ar[4], s->ar[5], s->ar[6], s->ar[7], s->bk, sp,
                    s->data[sp], s->data[(uint16_t)(sp + 1)],
                    s->data[(uint16_t)(sp + 2)], s->data[(uint16_t)(sp + 3)],
                    s->data[0x2d0d], s->rpt_active, (unsigned)s->rpt_count,
                    (unsigned)s->xpc);
            }
        }
        /* ANNEAU-EXEC: state BEFORE the instruction (see sp_corrupt_vidage).
         * Evaluated on every pass, hence on every RPT iteration, like AR5-BAS
         * just above. */
        C54xAnneauExec *ev_anneau = &g_anneau_exec[g_anneau_exec_idx++ % C54X_ANNEAU_N];
        ev_anneau->insn = s->insn_count; ev_anneau->pc = exec_pc; ev_anneau->op = exec_op;
        ev_anneau->xpc = (uint8_t)s->xpc; ev_anneau->sp = s->sp; ev_anneau->sp_apres = s->sp;
        ev_anneau->ar2 = s->ar[2]; ev_anneau->ar5 = s->ar[5]; ev_anneau->st0 = s->st0; ev_anneau->ar3 = s->ar[3]; ev_anneau->ar4 = s->ar[4]; ev_anneau->brc = s->brc;
        ev_anneau->rpt = s->rpt_active; ev_anneau->rpt_count = s->rpt_count;
        ev_anneau->intm = !!(s->st1 & ST1_INTM);
        ev_anneau->it = 0; ev_anneau->it_n = (uint16_t)g_c54x_it_prises;
        /* [trou-prog] a PC sliding through the empty program memory 0x2800..0x6fff (NOP) up to the
         * reset at 0x7000 -> DSP init, TCH state -1, DSP lost. Logged: the jump leading there. */
        /* [b81e] bitf *ar2(9),#0x8000 -> b829 orm #256,*(0x3fab): base 0xde57 of the TCH table.
         * Logged: which page AR2 designates when the bit is set. */
        if (exec_pc == 0xb81e && s->insn_count > 3000000) {
            static unsigned n_b81e;
            uint16_t a2 = s->ar[2];
            if (n_b81e++ < 60 || (s->data[(uint16_t)(a2 + 9)] & 0x8000))
                printf("  [b81e] ar2=%04x word9=%04x 3fc1=%04x W0[9]=%04x W1[9]=%04x 3fba=%d 4364=%u xpc=%u insn=%u\n",
                       a2, s->data[(uint16_t)(a2 + 9)], s->data[0x3fc1], s->data[0x0809], s->data[0x081d],
                       (int16_t)s->data[0x3fba], s->data[0x4364], s->xpc, s->insn_count);
        }
        /* + the register zone (pc < 0x60): jump to 0x0000 xpc=1 then ret in a loop, SP-CORRUPT. */
        if (((exec_pc >= 0x2800 && exec_pc < 0x7000) || exec_pc < 0x0060) && s->insn_count > 3000000) {
            static unsigned n_trou; static uint16_t pc_prec_trou;
            uint16_t pp = g_anneau_exec[(g_anneau_exec_idx - 2) % C54X_ANNEAU_N].pc;
            bool pp_trou = (pp >= 0x2800 && pp < 0x7000) || pp < 0x0060;
            if (!pp_trou && n_trou < 4) {
                n_trou++;
                printf("  [trou-prog] entry into empty memory pc=0x%04x from pc=0x%04x xpc=%u pmst=%04x SP=%04x stack=%04x %04x %04x insn=%u\n",
                       exec_pc, pp, s->xpc, s->pmst, s->sp, s->data[s->sp], s->data[(uint16_t)(s->sp + 1)],
                       s->data[(uint16_t)(s->sp + 2)], s->insn_count);
                c54x_anneau_vider_stdout("trou-prog", 512);   /* [2026-10-22 22:20] 120 -> 512 : remonter jusqu a l IT */
            }
            (void)pc_prec_trou;
        }
        /* Repeat state BEFORE execution: tells "the repeat was already
         * active" from "the instruction just executed IS the RPT that armed
         * it". Consumed by the RPT block at the end of the loop. */
        bool rpt_was_active = s->rpt_active;
        /* [2026-09-23] Sondes pures FBWATCH-*, derriere l'interrupteur. */
           /* C54X_SONDES : FBWATCH-* */
        /* CORR-ENTRY tracker (CALYPSO_CORRELATOR_TRACE=1): captures the
         * out -> in transition of the FB-det range [0x8d00..0x9000). */

        /* CALA-70C3 forensic probes. The DSP loops for ever on CALA A at
         * PROM0[0x70c3] with A = 0x0001_70c3, a self-reference. A_H = 0x0001
         * cannot come from a sign-extended `LD Smem,A`, which yields A_H in
         * {0x0000, 0xFFFF}, so the writer is an upstream DLD or something that
         * composes H and L. Three probes:
         *   1. source of the jump to 0x70c3 (XPC:PC plus the opcode at
         *      prev_pc), first-hit only to escape post-runaway pollution (the
         *      XPC MMR is overwritten once SP rampages through
         *      data[0x18..0x1F]);
         *   2. a counter on LD@0x70c1 - zero confirms a direct jump that skips
         *      the LD;
         *   3. the last writer of A (the PC that put 0x0001_70c3 there).
         * On by default, about 3 branches per instruction. */
        static int      p70c3_first    = 0;
        static uint64_t p70c1_counter  = 0;
        static uint16_t p_last_a_pc    = 0xFFFF;
        static int64_t  p_last_a_val   = 0;
        int64_t a_before_exec = s->a;

        /* [2026-09-23] Sondes pures CALA-70C3, derriere l'interrupteur. */
           /* C54X_SONDES : CALA-70C3 */

        {
            /* DISP-ENTRY: predecessor = the PC executed on the previous
             * iteration. */
            static uint16_t s_last_run_pc = 0;
            static uint16_t s_last_run_op = 0;
            g_prev_pc = s_last_run_pc;
            g_prev2_op = g_prev_op;     /* second to last (BC after cmpm/bitf ; st) */
            g_prev_op = s_last_run_op;
            /* Reliable TC: set by CMPM/BITF, kept across ANDM/ORM/XORM/ADDM #lk and ST/STM #k
             * (except STM to ST0), lost on any other instruction. See c54x_tc_par_rmw (c54x_exec.c). */
            {
                uint16_t h = g_prev_op & 0xFF00;
                if ((g_prev_op & 0xFE00) == 0x6000) g_tc_fiable = 1;
                else if (!((h >= 0x6800 && h <= 0x6B00) || h == 0x7600 || (h == 0x7700 && (g_prev_op & 0xFF) != 0x06)))
                    g_tc_fiable = 0;
            }
            s_last_run_pc = s->pc;
            s_last_run_op = exec_op;
        }

        /* [2026-09-23] Sondes pures AR3-TRIP .. LOOPTRACE. */
           /* C54X_SONDES : AR3-TRIP .. LOOPTRACE */

        {
            /* @BEQUILLE - SEED_5AC8 (+ SEED5AC8_VAL)  (CALYPSO_SEED5AC8, atoi>0, default
             *              OFF; _VAL defaults to 0x71f4, calypso_wire.env sets 0xa4c7)
             *   masks   : the population of mem[0x5ac8], the word the terminal RET (0xab38)
             *             pops to choose the go-live entry. Nothing writes it in this model,
             *             so the RET lands on PC=0 and storms.
             *   remove  : when it is known WHO writes mem[0x5ac8] on silicon. This is not a
             *             fix: in the ROM (PROM0.bin, little-endian) the boot at 0xb405 does
             *             ST #0xa4df,data[0x3f6d], so the go-live soft-vector is 0xa4df,
             *             which SKIPS both the IMR arming (0xa4c7 ORM #0x3000,IMR) and the
             *             enable (0xa4d0 RSBX INTM). Even a "correct" mem[0x5ac8] = 0x71f4
             *             therefore never arms the IMR; the real cause of the storm and of
             *             the missing enable is still open.
             */
            static int seed_on = -1;
            if (seed_on < 0) { const char *e = calypso_getenv("CALYPSO_SEED5AC8"); seed_on = (e && atoi(e) > 0) ? 1 : 0; }
            /* Wired to the DSP's own STM #0x5ac8,SP (PC=0xb382, op=0x7718),
             * so the seed follows the real stack init rather than an arbitrary
             * poke at the terminal BACC. Timing is safe: nothing writes
             * 0x5ac8 between 0xb382 and the RET at 0xab38. */
            if (seed_on && exec_pc == 0xb382) {
                /* Seed value, CALYPSO_SEED5AC8_VAL. The terminal RET pops
                 * mem[0x5ac8] to choose the go-live entry: 0x71f4 (default)
                 * goes through the trampoline to 0xa4df, which skips the
                 * RSBX INTM enable at 0xa4d0; 0xa4c7 enters at the ORM IMR, so
                 * the native RSBX INTM runs and the frame interrupt (delivered
                 * on bit 12) is actually taken. */
                static int sval = -1;
                if (sval < 0) { const char *e = calypso_getenv("CALYPSO_SEED5AC8_VAL");
                                sval = (e && *e) ? (int)strtoul(e, NULL, 0) : 0x71f4; }
                static unsigned sd = 0;
                if (sd < 8)
                    fprintf(stderr, "[c54x] SEED-5AC8 (cable@0xb382 STM SP) #%u : "
                            "mem[0x5ac8] 0x%04x->0x%04x SP=0x%04x op=0x%04x insn=%u\n",
                            ++sd, s->data[0x5ac8], (unsigned)sval, s->sp, exec_op, s->insn_count);
                s->data[0x5ac8] = (uint16_t)sval;
            }
        }
        /* [2026-09-23] Sondes pures GOLIVE-WATCH .. IMR-DYN. */
           /* C54X_SONDES : GOLIVE-WATCH .. IMR-DYN */
        {
            /* @BEQUILLE - KEEP_IMR (+ KEEP_IMR_VAL)  (CALYPSO_KEEP_IMR, EXISTS, default 1
             *              in hack/native/native_helped/wire; fallback value 0x52fd)
             *   masks   : the IMR clobber by 0xb37e (STM #0,IMR), which fires ~47 insns
             *             after go-live armed it, and by 0xa509 (which strips bit 12).
             *             s->imr is rewritten from the shadow data[0x435b] as soon as
             *             bit 5 drops, over the whole region [0xa4ca..0xdea0].
             *             Bit 5 is BRINT0 / vec 21, the "BSP buffer received" interrupt
             *             that wakes the correlator. Measured: go-live arms IMR=0x52fd
             *             178 times and 0xb37e wipes it each time; restoring only
             *             0x3050/0x0050 (bit 5 clear) masks BRINT0 for good, IFR bit 5
             *             stays pending for ever and the correlator is never dispatched.
             *             Hence the restore uses the real image, not a constant.
             *   remove  : when the firmware stops losing bit 5, that is when the go-live
             *             sequence 0xa4c7 / 0xa51b / 0xa582 runs in the right order.
             */
            static int ki = -1; static uint16_t kiv = 0;
            if (ki < 0) { ki = calypso_gate("CALYPSO_KEEP_IMR", 0);
                const char *e = calypso_getenv("CALYPSO_KEEP_IMR_VAL");
                kiv = (e && *e) ? (uint16_t)strtoul(e, NULL, 0) : 0x52fd; }
            if (ki && exec_pc >= 0xa4ca && exec_pc <= 0xdea0 && !(s->imr & 0x0020)) {
                uint16_t img = s->data[0x435b];            /* shadow IMR (= 0x52fd) */
                if (!(img & 0x0020)) img = kiv;            /* shadow without bit 5 -> fallback */
                s->imr = img;
                static unsigned kil = 0;
                if (kil++ < 8)
                    fprintf(stderr, "[c54x] KEEP-IMR re-armed IMR=0x%04x (bit5/BRINT0 preserved, "
                            "shadow d[435b]=0x%04x) @PC=0x%04x insn=%u\n",
                            s->imr, s->data[0x435b], exec_pc, s->insn_count);
            }
        }
        if (exec_pc == 0xa4d4) {
            static unsigned wt = 0; static uint16_t last = 0xffff;
            uint16_t fl = s->data[0x3f70];
            /* @BEQUILLE - FORCE_GOLIVE  (CALYPSO_FORCE_GOLIVE, atoi>0, default OFF;
             *              empty in hack.env)
             *   masks   : the go-live wait loop tests bit 1 of data[0x3f70], which only the
             *             setter at 0xde9c writes, and that setter is itself conditioned on
             *             the control cells 0x098a/0x098c that the ARM leaves at 0. The bit
             *             is set here, at the 0xa4d4 test.
             *   remove  : as soon as the ARM handshake (ARM2DSP_BGEN) gets the flow past
             *             0xddf5 and the native setter 0xde9c runs.
             */
            { static int fg = -1; if (fg < 0) { const char *e = calypso_getenv("CALYPSO_FORCE_GOLIVE"); fg = (e && atoi(e) > 0) ? 1 : 0; }
              if (fg && !(fl & 0x0002)) { s->data[0x3f70] = (uint16_t)(fl | 0x0002); fl = s->data[0x3f70];
                static unsigned fgc = 0; if (fgc++ < 8) fprintf(stderr, "[c54x] FORCE-GOLIVE 0x3f70 |= bit1 -> 0x%04x insn=%u\n", fl, s->insn_count); } }
            /* WAIT-TEST (probe) behind the switch; FORCE_GOLIVE above stays
             * active. */
        }

        if (exec_pc == 0x013b) {
            /* @BEQUILLE - ISR_TO_8341  (CALYPSO_ISR_TO_8341, EXISTS, default OFF)
             *   masks   : the overlay ISR prologue 0x013b derails and never reaches the FB
             *             LUT at 0x8341, which does the complete correlator setup (BRC, BK,
             *             data pointers) that the forced entry at 0x8d00 short-circuits into
             *             a dead MAC loop. The frame interrupt vectors 0x00f0 -> 0x7234
             *             (B 0x013b) -> the prologue, so s->pc is forced to 0x8341 when the
             *             interrupt comes from the frame scheduler (g_prev_pc == 0x7234).
             *   remove  : as soon as the 0x013b prologue ends at 0x8341 through its own flow
             *             (same condition as a successful FIX_3FCD).
             *   note    : calypso_wire.env unsets this EXPLICITLY - an empty ":=" under
             *             set -a would turn this EXISTS gate on. Never convert it to ":=".
             */
            static int r8 = -1;
            if (r8 < 0) r8 = calypso_gate("CALYPSO_ISR_TO_8341", 0);
            if (r8 && g_prev_pc == 0x7234) {
                static unsigned r8n = 0;
                if (r8n++ < 8)
                    fprintf(stderr, "[c54x] ISR-TO-8341 : frame ISR 0x013b -> 0x8341 "
                            "(full FB LUT setup) prev=0x%04x insn=%u\n",
                            g_prev_pc, s->insn_count);
                s->pc = 0x8341;
                return 0;
            }
        }

        if (exec_pc == 0x8d00) {
            /* @BEQUILLE - CORR_SETUP (+ CORR_AR1/_AR4/_AR5)  (CALYPSO_CORR_SETUP, EXISTS,
             *              default OFF)
             *   masks   : the pointer setup the native LUT at 0x8341 performs before entering
             *             0x8d00 (STM #0x2f22,AR1 / #0x2be4,AR4 / #0x0060,AR5, disassembled at
             *             PROM0 0x8347/0x8349/0x834b). Without those pointers the MAC loops at
             *             0x8e8b/0x8e8c without concluding, because 0x8d00 is reached through
             *             BSP_DISPATCH_FB instead. The constants are injected at the
             *             correlator entry.
             *   remove  : when the native path goes through 0x8341 before 0x8d00.
             *   note    : EXISTS idiom - an empty ":=" would TURN IT ON, hence the explicit
             *             unset in calypso_wire.env. Measured ineffective: the ARs are
             *             rewritten before 0x8e8b.
             */
            static int cs = -1; static uint16_t a1 = 0, a4 = 0, a5 = 0;
            if (cs < 0) {
                cs = calypso_gate("CALYPSO_CORR_SETUP", 0);
                const char *e;
                a1 = (e = calypso_getenv("CALYPSO_CORR_AR1")) && *e ? (uint16_t)strtoul(e,0,0) : 0x2f22;
                a4 = (e = calypso_getenv("CALYPSO_CORR_AR4")) && *e ? (uint16_t)strtoul(e,0,0) : 0x2be4;
                a5 = (e = calypso_getenv("CALYPSO_CORR_AR5")) && *e ? (uint16_t)strtoul(e,0,0) : 0x0060;
            }
            if (cs) {
                s->ar[1] = a1; s->ar[4] = a4; s->ar[5] = a5;
                static unsigned csn = 0;
                if (csn++ < 8)
                    fprintf(stderr, "[c54x] CORR-SETUP @0x8d00 : AR1=0x%04x AR4=0x%04x "
                            "AR5=0x%04x (LUT setup 0x8341 injected) insn=%u\n",
                            a1, a4, a5, s->insn_count);
            }
        }
        calypso_arm2dsp_on_dsp_step(s, exec_pc);

        if (exec_pc == 0xa4ca) {
            /* @BEQUILLE - POKE_A4C7_ONCE  (CALYPSO_POKE_A4C7_ONCE, atoi>0, default OFF)
             *   masks   : 0xa4c7 (ORM #0x3000,IMR, the ROM's own IMR arming) is never
             *             reached: the flow always enters the go-live wait loop directly at
             *             0xa4ca, three words later, and 0xa4c7 has zero hits. The FIRST
             *             arrival at 0xa4ca is redirected to 0xa4c7, so the CPU executes the
             *             real ROM instruction and falls through into 0xa4ca normally. No
             *             register or memory value is poked - only the entry PC, once.
             *             Answers: does IMR arm to 0x3000, does the frame interrupt then
             *             vector to vec 28, does d_fb_det become non-zero, and do
             *             data[0x3f70] and data[0x435b] populate as well (single-root-cause
             *             test)?
             *   remove  : as soon as the upstream path (0xa4cd BC AEQ, or the setter of
             *             d[434e]/d[434f]) falls through into 0xa4c7.
             *   note    : calypso_hack.env itself calls this "falsification, not a fix".
             */
            static int poke_en = -1;
            if (poke_en < 0) { const char *e = calypso_getenv("CALYPSO_POKE_A4C7_ONCE"); poke_en = (e && atoi(e) > 0) ? 1 : 0; }
            static int poke_done = 0;
            if (poke_en && !poke_done) {
                poke_done = 1;
                fprintf(stderr, "[c54x] POKE-A4C7-ONCE: redirecting PC 0xa4ca -> "
                        "0xa4c7 (let ROM's own ORM #0x3000,IMR run) insn=%u\n",
                        s->insn_count);
                s->pc = 0xa4c7;
                return 0;
            }
        }

        /* CALA-71DA (CALYPSO_CALA_71DA, read-only): the generic
         * save/dispatch/restore wrapper at 0x71c0-0x71f2 (19 PSHM; ST0=0,
         * ST1=0x6900; CALA at 0x71da; 19 POPM; RET) dispatches to the address
         * in A. Logs A just before the CALA, to tell whether this dispatcher
         * ever calls anything other than a no-op stub - the same closed
         * self-referential loop as data[0x4387] -> 0xab38. */

        {
            /* @BEQUILLE - C54X_FORCE_IMR  (CALYPSO_C54X_FORCE_IMR=<hex>, default OFF)
             *   masks   : the IMR re-arming after the ROM's STM #0,IMR at 0xb37e (insn
             *             ~1047), which is never undone before the scheduler at 0xb41c, so
             *             the frame interrupt stays masked and the DSP spins; and the
             *             RSBX INTM the ROM only plays after go-live. The requested bits are
             *             ORed into the IMR on every step outside an ISR, and INTM is cleared
             *             inside [0xb380..0xb440]. A typical value is 0x52fd (bit 3 INT3,
             *             bit 5 BRINT0, ...). Falsifiable test of the chain
             *             IMR -> interrupt -> 0x0fff -> go-live.
             *   remove  : when the go-live state machine reaches 0xa582 and sets the IMR
             *             itself.
             */
            static int fimr = -1; static uint16_t fimrv = 0;
            if (fimr < 0) { const char *e = calypso_getenv("CALYPSO_C54X_FORCE_IMR");
                fimrv = (e && *e) ? (uint16_t)strtoul(e, NULL, 0) : 0; fimr = fimrv ? 1 : 0; }
            if (fimr && (s->imr & fimrv) != fimrv) {
                static unsigned fic = 0;
                if (fic++ < 8)
                    fprintf(stderr, "[c54x] FORCE-IMR 0x%04x |= 0x%04x @PC=0x%04x insn=%u\n",
                            s->imr, fimrv, exec_pc, s->insn_count);
                s->imr |= fimrv;
            }
            /* The idle scheduler loop b380-b440 must run with INTM=0 (waiting
             * for an interrupt), but the ROM only clears INTM (RSBX at 0xa51b)
             * after go-live - a chicken and egg. INTM is therefore cleared
             * outside ISRs only, inside the idle loop, so IRQ-LEVEL can serve
             * the latched frame interrupt. ISRs (low PCs, 0x7234) are left
             * alone. */
            if (fimr && exec_pc >= 0xb380 && exec_pc <= 0xb440 && (s->st1 & ST1_INTM) &&
                ((s->pmst >> PMST_IPTR_SHIFT) & 0x1FF) != 0x1FF) {
                static unsigned ftc = 0;
                if (ftc++ < 8)
                    fprintf(stderr, "[c54x] FORCE-INTM clr @PC=0x%04x IFR=0x%04x IMR=0x%04x insn=%u\n",
                            exec_pc, s->ifr, s->imr, s->insn_count);
                s->st1 &= ~ST1_INTM;
            }
        }

        {
            /* @BEQUILLE - FORCE_098  (CALYPSO_FORCE_098=<hexval>, default empty/OFF;
             *              hack.env)
             *   masks   : the ARM never sets the d_background handshake cells
             *             0x098a/0x098c that the phase state machine (0xddeb, 0xde86)
             *             reads back. They are written non-zero on the DSP side just BEFORE
             *             the LD *(0x098c) / *(0x098a) of the setters (0xde86 on the GO
             *             path, 0xde94, 0xb3e4), which tests whether the DSP then takes the
             *             GO branch at 0xddf5, sets bit 1 and goes live.
             *   remove  : as soon as CALYPSO_ARM2DSP_BGEN sets those cells through the ARM
             *             bridge, with the right causality; calypso_hack.env already
             *             declares the replacement.
             */
            static int f98 = -1; static uint16_t f98v = 0;
            if (f98 < 0) { const char *e = calypso_getenv("CALYPSO_FORCE_098");
                f98v = (e && *e) ? (uint16_t)strtoul(e, NULL, 0) : 0; f98 = f98v ? 1 : 0; }
            if (f98 && (exec_pc == 0xde86 || exec_pc == 0xde94 || exec_pc == 0xb3e4 ||
                        exec_pc == 0xa5bd)) {
                s->data[0x098a] = f98v; s->data[0x098c] = f98v;
                static unsigned f9c = 0;
                if (f9c++ < 12)
                    fprintf(stderr, "[c54x] FORCE-098 @0x%04x data[098a/c]=0x%04x insn=%u\n",
                            exec_pc, f98v, s->insn_count);
            }
        }
        if (exec_pc >= 0xa4ca && exec_pc <= 0xa575) {
            /* @BEQUILLE - GOLIVE_TASKW  (CALYPSO_GOLIVE_TASKW, EQ1, default OFF)
             *   masks   : the firmware clears d[0x3f92] with ST #0 at 0xa4c4 and should
             *             re-arm it with ORM #0x0800 at 0xa539, but that native setter is
             *             skipped (d[5a00] == 0x88), so the FB-task bit stays 0 for ever and
             *             the DSP scheduler never dispatches the correlator. The ORM is
             *             replayed here, and only once the ARM has actually ordered go-live
             *             (bit 15 of d[0x0810], set by the CTRLSYS wire): right ARM -> DSP
             *             causality, right bit (0x0800), and an OR so the other scheduler
             *             bits are not overwritten.
             *   remove  : as soon as 0xa539 really executes (its d[5a00] predicate holds the
             *             right value), which makes the replay redundant.
             *   note    : inert without ARM2DSP_CTRLSYS, which sets data[0x0810] bit 15.
             */
            static int gt = -1;
            if (gt < 0) { const char *e = calypso_getenv("CALYPSO_GOLIVE_TASKW");
                          gt = (e && *e == '1') ? 1 : 0; }
            if (gt && (s->data[0x0810] & 0x8000)) {
                s->data[0x3f92] |= 0x0800;   /* replay of ORM #0x0800 @0xa539 */
                static unsigned glg = 0;
                if (glg++ < 8)
                    fprintf(stderr, "[c54x] GO-LIVE-TASKW @0x%04x d[3f92]=0x%04x "
                            "(ORM 0xa539 replayed, ARM 0810 bit15 set) insn=%u\n",
                            exec_pc, s->data[0x3f92], s->insn_count);
            }
        }
        /* [2026-09-23] Sondes pures SM-TRACE .. PBRET. */
           /* C54X_SONDES : SM-TRACE .. PBRET */

        {
            /* @BEQUILLE - GOLIVE_REDIRECT  (CALYPSO_DSP_GOLIVE_BOOT, EXISTS, default OFF)
             *   masks   : writes s->pc = 0xb3ec when the DSP reaches 0xb3ff, i.e. the
             *             go-live soft-vector choice the boot ROM does not make in this
             *             model. The DSP then runs the go-live path in the FOREGROUND,
             *             setting up its own context - this is a redirect, not a
             *             vectorisation onto an unset context. Side effect: inhibits
             *             VEC28-FORCE in c54x_interrupt_ex.
             *   remove  : when data[0x3f6d] is populated by the ROM path and points at
             *             0xa4c7.
             */
            static int g_golive = -1;
            if (g_golive < 0) g_golive = calypso_gate("CALYPSO_DSP_GOLIVE_BOOT", 0);
            if (g_golive) {
                static int gdone = 0;
                if (!gdone && s->pc == 0xb3ff) {
                    gdone = 1;
                    fprintf(stderr, "[c54x] GOLIVE-REDIRECT pc 0xb3ff(wait) -> 0xb3ec(go-live "
                            "path: set flags + CALL 0xa9ea + BACC 0x703d -> context + IMR) "
                            "IMR=0x%04x SP=0x%04x insn=%u\n",
                            s->imr, s->sp, s->insn_count);
                    s->pc = 0xb3ec;
                }
            }
        }
        /* [2026-09-23] Sondes pures DERAIL-ZERO, DERAIL-ORIGIN. */
           /* C54X_SONDES : DERAIL-ZERO, DERAIL-ORIGIN */
        /* Silent capture of the LUT slot read at 0x834d
         * (LD (DP<<7|0x07)<<1,A). One compare per instruction and no log, so
         * no timing impact. Feeds the BLACKHOLE-CALA probe (self-CALA at
         * 0x70c3). */
        if (s->pc == 0x834d) {
            g_disp_lut_ea  = (uint16_t)(((s->st0 & 0x1FF) << 7) | 0x07);
            g_disp_lut_val = s->data[g_disp_lut_ea];
        }
        uint16_t sp_before_exec = s->sp;
        uint16_t ds_before = s->delay_slots;  /* delay slots are counted in WORDS */
        /* SHADOW-DADST pre-capture (read-only). Gated on the DADST/DSADT
         * opcode (0x5a/0x5b/0x5e/0x5f) everywhere, not on PC 0x9a80, which
         * varies between runs (narrow versus wide). This family falls into
         * SFTL (case 0x5). Captures the state BEFORE, for the A and B deltas,
         * the AR5 walk and the shadow-correct result; the logged PC shows
         * where it actually runs. */
        int64_t  sd_a0 = s->a, sd_b0 = s->b;
        uint16_t sd_ar5_0 = s->ar[5], sd_lhi = 0, sd_llo = 0;
        uint8_t  sd_sub = (exec_op >> 8) & 0xFF;
        int sd_armed = C54X_SONDES && (sd_sub == 0x5a || sd_sub == 0x5b
                        || sd_sub == 0x5e || sd_sub == 0x5f);   /* [2026-09-23] sonde */
        if (sd_armed) {
            sd_lhi = s->data[s->ar[5]];
            sd_llo = s->data[(uint16_t)(s->ar[5] + 1)];
        }
        /* PISTE-PC: step-by-step trace of a PC RANGE, with the real opcode as
         * the core sees it and the registers BEFORE execution. Env:
         * CALYPSO_PISTE_LO / CALYPSO_PISTE_HI / CALYPSO_PISTE_N (default 400).
         * Motivation: the stage that rewrites the soft-bit buffer at 0x2a00
         * emits 142 zeros on 7 of 12 SB jobs and sane values on the other 5.
         * Unlike the probes in c54x_mem.c, the PC printed here is the one
         * BEFORE the advance, so it is the instruction's real PC. */
        uint16_t t_avant_piste = s->t; uint16_t pc_avant_piste = s->pc;
        int64_t a_avant_piste = s->a, b_avant_piste = s->b;
        consumed = c54x_exec_one(s);
        ev_anneau->sp_apres = s->sp;                              /* ANNEAU-EXEC */
        ev_anneau->it = (g_c54x_it_prises != it_avant);
        ev_anneau->it_n = (uint16_t)g_c54x_it_prises;
        /* [2026-09-21] OVERFLOW AND OVM. The core computed 40-bit results and
         * never set OVA/OVB nor honoured OVM (grep: OVM appeared in comments
         * only). On silicon every ALU/MAC/shift result that leaves the 32-bit
         * range sets OVdst and, with OVM=1, is saturated to 0x7FFFFFFF /
         * 0xFF80000000 (SPRU172C 3.x "overflow handling"). The normal-burst
         * demodulator of the ROM sets and resets OVM 20 times per burst and
         * SATs 214 times: its arithmetic relies on this. Measured before the
         * fix: the demod of a normal burst was perfect or random depending on
         * the data (bursts 2 of SI3, 1 of SI1/SI4 only), the same burst in
         * four positions gave four results, and the ISA scorecard failed NEG,
         * ABS, RND on exactly these semantics. Applied after the instruction
         * on the accumulator(s) it wrote; dual 16-bit mode (C16) is exempt
         * ("unsaturated"). CALYPSO_C54X_OVM=0 restores the old behaviour. */
        {
            static int ovm_on = -1;
            if (ovm_on < 0) { const char *e = getenv("CALYPSO_C54X_OVM"); ovm_on = (e && *e == '0') ? 0 : 1; }
            /* CALYPSO_C54X_OVM_LOGIQUE=1: LOGICAL instructions do not saturate (SPRU172C: SFTL,
             * AND/OR/XOR, ROL/ROR/ROLTC do not depend on OVM). Saturating `sftl a,11` in the FR
             * codec (PDROM 0xe4c4, reading bits 0-2 of the a_dd_0 header with OVM=1) would turn
             * the sign-extended header c200 into 0x7fffffff -> bits "111" -> every frame judged
             * bad -> parameters replaced -> mute speech. */
            static int ovm_logique = -1;
            if (ovm_logique < 0) ovm_logique = calypso_gate("CALYPSO_C54X_OVM_LOGIQUE", 1);
            bool op_logique = ovm_logique && (
                (exec_op & 0xFC80) == 0xF080 ||                                    /* SFTL, AND/OR/XOR acc,shift */
                (exec_op & 0xFCF0) == 0xF030 || (exec_op & 0xFCF0) == 0xF040 ||    /* AND/OR #lk,shift */
                (exec_op & 0xFCF0) == 0xF050 ||                                    /* XOR #lk,shift */
                (exec_op & 0xFCFF) == 0xF063 || (exec_op & 0xFCFF) == 0xF064 ||    /* AND/OR #lk,16 */
                (exec_op & 0xFCFF) == 0xF065 ||                                    /* XOR #lk,16 */
                (exec_op & 0xFE00) == 0x1800 || (exec_op & 0xFE00) == 0x1A00 ||    /* AND/OR Smem */
                (exec_op & 0xFE00) == 0x1C00 ||                                    /* XOR Smem */
                (exec_op & 0xFEFC) == 0xF490);                                     /* ROR/ROL/ROLTC */
            if (ovm_on && !(s->st1 & ST1_C16) && !op_logique) {
                for (int k = 0; k < 2; k++) {
                    int64_t *acc = k ? &s->b : &s->a;
                    if (*acc == (k ? b_avant_piste : a_avant_piste)) continue;
                    int64_t v = sext40(*acc);
                    if (v > 0x7FFFFFFFLL || v < -0x80000000LL) {
                        s->st0 |= k ? ST0_OVB : ST0_OVA;
                        /* The saturated negative value must be -2^31 SIGN-EXTENDED, like every
                         * accumulator of the core (sext40): (int64_t)0xFF80000000LL is a POSITIVE
                         * int64, and a following arithmetic shift (STH src,ASM,Smem...) would yield
                         * +0x7fc0 instead of -64 (scaling of the SCH soft values, PROM0 0x7e6f mpyr /
                         * 0x7e70 sfta a,3 / 0x7e71 sth a,asm -> wrong SB as soon as the soft values
                         * saturate). CALYPSO_SAT_NEG_ANCIEN=1 = positive int64 variant. */
                        static int sat_neg_ancien = -1;
                        if (sat_neg_ancien < 0) { const char *e = getenv("CALYPSO_SAT_NEG_ANCIEN"); sat_neg_ancien = (e && *e == '1') ? 1 : 0; }
                        if (s->st1 & ST1_OVM) *acc = (v < 0) ? (sat_neg_ancien ? (int64_t)0xFF80000000LL : -0x80000000LL) : 0x7FFFFFFFLL;
                    }
                }
            }
        }
        /* PISTE-T: logs EVERY change of the T register inside an instruction
         * window (CALYPSO_T_LO / CALYPSO_T_HI, in insns). Motivation: every
         * mpy of the SB chain computes T*Smem with T == 0 while the memory
         * operands are sane, so who loads T and when has to be measured, not
         * guessed.
         * [2026-09-23] Sondes pures PISTE-T .. DECODE-AUDIT derriere
         * l'interrupteur. */
           /* C54X_SONDES : PISTE-T .. DECODE-AUDIT */
        /* INTM-TRANS: every toggle of the INTM bit (ST1 bit 11) with the PC
         * and opcode that caused it. Answers "does INTM ever reach 0, and if
         * so who re-arms it". Silent unless CALYPSO_INTM_TRANS is set. */
        {
            static int g_intm_prev_tr = -1, g_intm_tr_en = -1;
            if (g_intm_tr_en < 0) { const char *e = calypso_getenv("CALYPSO_INTM_TRANS");
                                    g_intm_tr_en = (e && *e != 0) ? 1 : 0; }
            int intm_now_tr = !!(s->st1 & ST1_INTM);
            if (intm_now_tr != g_intm_prev_tr && g_intm_tr_en) {
                fprintf(stderr, "[c54x] INTM-TRANS %d->%d PC=0x%04x op=0x%04x "
                        "IFR=0x%04x IMR=0x%04x insn=%u\n",
                        g_intm_prev_tr, intm_now_tr, exec_pc, exec_op,
                        s->ifr, s->imr, s->insn_count);
            }

            /* @BEQUILLE - INTM_ACK  (CALYPSO_INTM_ACK, default 0)
             *   masks   : three gestures that belong to the other side and never
             *             arrive. (a) The ARM firmware's "new IRQ agreement" epilogue
             *             does not reach our INTH on the native path - real hardware
             *             writes IRQ_CTRL bit 0 there. (b) The ARM write of
             *             d_dsp_page is swallowed by the 2-byte overlay registered at
             *             priority 10 on 0xFFD001A8, so the cell keeps its boot value
             *             and B_GSM_TASK never reaches the DSP - real firmware sets
             *             d_dsp_page = B_GSM_TASK|w_page in dsp_end_scenario().
             *             (c) No time base drives TINT0, because
             *             calypso_tint0_start() is never called. All three are
             *             triggered from the DSP here instead.
             *   remove  : once the d_dsp_page overlay is replaced by a real
             *             pass-through (the ARM writes, the DSP reads) and the ROM's
             *             TIMER0 is actually programmed (TCR TSS=0). Each gesture then
             *             goes back to its owner.
             *
             * Transition direction:
             *   0->1 (interrupt taken) -> ACK ARM: the DSP accepts the request raised
             *                       by the ARM/TPU; close the agreement on the INTH
             *                       side and set d_dsp_page = B_GSM_TASK|w_page.
             *   1->0 (RETE)       -> ACK DSP: the DSP has finished its ISR; release
             *                       the frame interrupt LEVEL hold and flip the read
             *                       page (mirror of r_page ^= 1).
             *   either            -> TINT0 tick (vec 20 / IMR bit 4).
             *
             * CALYPSO_INTM_ACK_SWAP=1 swaps the two directions.
             * CALYPSO_INTM_ACK_NO_TINT0=1 keeps the acks without the tick.
             */
            if (intm_now_tr != g_intm_prev_tr && g_intm_prev_tr >= 0) {
                static int _ia = -1, _iswap = -1, _int0 = -1;
                static int _iarm = -1, _idsp = -1, _idpage = -1;
                static unsigned _idpage_every = 0;
                static int _busy = 0;
                if (_ia < 0) {
                    _ia    = calypso_gate("CALYPSO_INTM_ACK", 0);
                    _iswap = calypso_gate("CALYPSO_INTM_ACK_SWAP", 0);
                    _int0  = calypso_getenv("CALYPSO_INTM_ACK_NO_TINT0") ? 0 : 1;
                    /* Each gesture is separately switchable, for A/B. Default
                     * follows INTM_ACK, except the d_dsp_page write, which is
                     * explicitly opt-in.
                     *   CALYPSO_INTM_ACK_NO_ARM=1    disable the ARM ack (INTH)
                     *   CALYPSO_INTM_ACK_NO_DSP=1    disable the DSP ack (level hold)
                     *   CALYPSO_INTM_ACK_DPAGE=1     enable the d_dsp_page write
                     *   CALYPSO_INTM_ACK_DPAGE_EVERY default 65536 insns (= the
                     *                                measured TIMER0 period = frame
                     *                                cadence)
                     *
                     * The period matters: writing d_dsp_page on every interrupt taken
                     * fires ~1000 times, whereas dsp_end_scenario() writes it ONCE PER
                     * FRAME (osmocom-bb layer1/sync.c -> calypso/dsp.c:471). That
                     * hammered the DSP synchronisation cell at ~50x the frame
                     * cadence. */
                    _iarm   = calypso_getenv("CALYPSO_INTM_ACK_NO_ARM") ? 0 : 1;
                    _idsp   = calypso_getenv("CALYPSO_INTM_ACK_NO_DSP") ? 0 : 1;
                    _idpage = calypso_gate("CALYPSO_INTM_ACK_DPAGE", 0);
                    { const char *_e = calypso_getenv("CALYPSO_INTM_ACK_DPAGE_EVERY");
                      _idpage_every = (_e && *_e) ? (unsigned)strtoul(_e, NULL, 0) : 65536u;
                      if (_idpage_every < 1) _idpage_every = 65536u; }
                    if (_ia)
                        fprintf(stderr, "[c54x] INTM_ACK=1 (CRUTCH): ARM ack on "
                                "%s (INTH=%d dpage=%d/%u insn), DSP ack on %s (=%d), "
                                "tick TINT0=%d\n",
                                _iswap ? "1->0 (RETE)" : "0->1 (IRQ taken)",
                                _iarm, _idpage, _idpage_every,
                                _iswap ? "0->1 (IRQ taken)" : "1->0 (RETE)", _idsp, _int0);
                }
                if (_ia && !_busy) {
                    _busy = 1;
                    int _entree = _iswap ? (intm_now_tr == 0) : (intm_now_tr == 1);

                    if (_entree) {
                        /* --- ACK ARM ------------------------------------- */
                        if (_iarm) calypso_inth_arm_ack();
                        /* d_dsp_page = B_GSM_TASK | w_page (dsp.c:471), at most
                         * once per frame - see the note above. */
                        if (_idpage) {
                            static unsigned _last = 0;
                            if (_last == 0 || (s->insn_count - _last) >= _idpage_every) {
                                static uint16_t _wpage = 0;
                                uint16_t _v = (uint16_t)(0x0002 | _wpage);
                                s->data[0x08D4] = _v;
                                if (s->api_ram) s->api_ram[0x08D4 - C54X_API_BASE] = _v;
                                _wpage ^= 1;                  /* w_page ^= 1 */
                                _last = s->insn_count;
                                static unsigned _n = 0;
                                if (_n++ < 40)
                                    fprintf(stderr, "[c54x] INTM_ACK ARM : IRQ agreement + "
                                            "d_dsp_page=0x%04x (B_GSM_TASK|w_page) PC=0x%04x "
                                            "insn=%u\n", _v, exec_pc, s->insn_count);
                            }
                        }
                    } else if (_idsp) {
                        /* --- ACK DSP ------------------------------------- */
                        g_frame_it_level = false;   /* release the LEVEL hold */
                        if (g_last_intr_vec >= 0) {
                            /* end of service: the source that was served drops */
                            if (g_last_intr_vec == 28)
                                c54x_ifr_clear(s, (uint16_t)(1u << 12), "intm-ack-dsp");
                            g_last_intr_vec = -1;
                        }
                        /* mirror of sync.c: r_page ^= 1 after consumption */
                        {
                            static uint16_t _rpage = 0;
                            _rpage ^= 1;
                            static unsigned _n = 0;
                            if (_n++ < 40)
                                fprintf(stderr, "[c54x] INTM_ACK DSP: level hold released, "
                                        "r_page=%u PC=0x%04x insn=%u\n",
                                        _rpage, exec_pc, s->insn_count);
                        }
                    }

                    /* --- TINT0 tick (vec 20 / IMR bit 4) ------------------ */
                    if (_int0) {
                        static unsigned _n = 0;
                        if (_n++ < 40)
                            fprintf(stderr, "[c54x] INTM_ACK TINT tick "
                                    "IMR=0x%04x IFR=0x%04x insn=%u\n",
                                    s->imr, s->ifr, s->insn_count);
                        c54x_fire_tint(s);   /* honours the IMR; SPRU131 5.1: bit 3 / vec 19 */
                    }
                    _busy = 0;
                }
            }

            g_intm_prev_tr = intm_now_tr;
        }

        /* [2026-09-23] Sondes pures SP event ring (g_spring, g_sp_ledger,
         * SP-DANGER, ORPHAN) .. XPCWATCH, derriere l'interrupteur. */
           /* C54X_SONDES : SP event ring .. XPCWATCH */
        {   /* @BEQUILLE - FORCE_VEC  (CALYPSO_FORCE_VEC=<n>, VALUE, inert by default)
             *   masks   : the HARDWARE SOURCE of a DSP interrupt this model does not
             *             implement. Measured: the FB task arms
             *             data[0x0158..0159] = "call 0x728a" (13 times), that trampoline
             *             is only reachable through interrupt slot 30
             *             (data 0x00F8-0x00FB = "fb 0x0158", copied from PDROM 0xe399 by
             *             the reada at 0xb4c9), IMR bit 14 (= vec - 16) is permanently
             *             unmasked in every IMR measured, and the IFR NEVER takes
             *             anything but 0x0020/0x0008: nothing ever raises that bit. Four
             *             leads were eliminated by measurement (task/loop race, masked
             *             IMR, end-of-DMA interrupt, program bank never switched - XPC
             *             does see pages 0 AND 1).
             *   remove  : as soon as it is known WHICH hardware line carries this vector
             *             on the Calypso. This is a DOCUMENTATION gap (the DSP interrupt
             *             table is nowhere in the repository), not a bug to grep for.
             *   note    : this gate is not a fix, it is a decisive test - it says whether
             *             everything downstream of the vector is healthy. If it is, the
             *             problem reduces to identifying and wiring the source.
             *   WARNING : together with SEED5AC8 and DISPATCH_INSTALL that makes THREE
             *             simultaneous crutches: what is measured is no longer the native
             *             behaviour but what it would do with three holes plugged.
             *             Acceptable for a test, not as a configuration.
             *
             * Trigger: injection happens only while the FB handler is actually armed
             * (data[0x0159] == 0x728a), never in the window where the main loop has put
             * back its light handler 0x7242 - otherwise the test would measure the other
             * path. Cadence CALYPSO_FORCE_VEC_PERIOD insns (default 65536 = one per
             * frame), hard limit of 200 injections, 20 log lines. */
            static int _fv = -2, _fvbit = -1; static unsigned _fvn = 0, _fvper = 65536;
            static uint32_t _fvlast = 0;
            if (_fv == -2) {
                const char *e = calypso_getenv("CALYPSO_FORCE_VEC");
                _fv = (e && *e) ? (int)strtol(e, NULL, 0) : -1;
                const char *p = calypso_getenv("CALYPSO_FORCE_VEC_PERIOD");
                if (p && *p) _fvper = (unsigned)strtoul(p, NULL, 0);
                if (_fv >= 0) {
                    _fvbit = _fv - 16;
                    fprintf(stderr, "[c54x] FORCE-VEC armed: vector %d (IMR bit %d), "
                            "1 injection / %u insn when data[0x0159]==0x728a, "
                            "cap 200 (CRUTCH, see calypso_c54x.c)\n",
                            _fv, _fvbit, _fvper);
                }
            }
            if (_fv >= 16 && _fvbit >= 0 && _fvn < 200 &&
                (s->insn_count - _fvlast) >= _fvper &&
                s->data[0x0159] == 0x728a) {
                _fvlast = s->insn_count;
                if (++_fvn <= 20)
                    fprintf(stderr, "[c54x] FORCE-VEC #%u injection vec=%d bit=%d "
                            "IMR=0x%04x IFR=0x%04x INTM=%d PC=0x%04x insn=%u\n",
                            _fvn, _fv, _fvbit, s->imr, s->ifr,
                            !!(s->st1 & ST1_INTM), exec_pc, s->insn_count);
                c54x_interrupt_ex(s, _fv, _fvbit);
            }
        }
        /* Pure probes TRACEFROM .. TASKGO (SCANREF/SCANFB/SCAN43D8 switch
         * s->xpc for the duration of the scan and restore it). */
           /* C54X_SONDES : TRACEFROM .. TASKGO */
        {   /* @BEQUILLE - DISPATCH_INSTALL  (CALYPSO_DISPATCH_INSTALL=0xNNNN,
             *              VALUE, unset by default = inert)
             *   masks   : the routine that ought to install a task handler in
             *             data[0x43d8]. Measured: that cell only ever receives the
             *             0xab38 plug (a RET), written once by 0xbb00, and nothing
             *             writes it again - confirmed statically (2 references across
             *             the 5 ROMs) and at runtime. 0xb01c re-reads it on EVERY
             *             frame and 0xb01e calls it, so the DSP acknowledges each task
             *             and does nothing.
             *   remove  : as soon as it is known WHICH routine should populate
             *             0x43d8. This gate is not a fix, it is a decisive test: it
             *             says whether the rest of the chain lights up once the
             *             handler is right. If it does, the question reduces to the
             *             installer.
             *
             * Measured candidates: 0xab77 = table[5], which reads d_task_md
             * (*AR1(0x0004)) and tests its bit 15 - the most plausible for the FB
             * task; 0xb284 = fcall 0x770a, the entry of the publisher's bank, never
             * reached otherwise.
             *
             * Only the plug is overwritten: if a real handler is ever installed, this
             * gate will not mask it, it will fall silent. */
            static int _di2 = -2, _ditask = -1; static unsigned _din2 = 0;
            if (_di2 == -2) {
                const char *e = calypso_getenv("CALYPSO_DISPATCH_INSTALL");
                _di2 = (e && *e) ? (int)strtoul(e, NULL, 0) : -1;
                const char *t = calypso_getenv("CALYPSO_DISPATCH_INSTALL_TASK");
                _ditask = (t && *t) ? atoi(t) : -1;   /* -1 = any task */
                if (_di2 >= 0)
                    fprintf(stderr, "[c54x] DISPATCH-INSTALL armed: data[0x43d8] "
                            "<- 0x%04x for d_task_md=%s (CRUTCH, see "
                            "calypso_c54x.c)\n", (unsigned)_di2,
                            _ditask < 0 ? "any nonzero task" : "the requested task");
            }
            /* @BEQUILLE - FORCE_TASK  (CALYPSO_FORCE_TASK=<n>, default OFF)
             *   masks   : the L1's inability to SUSTAIN its CCCH command. It orders a
             *             task to the DSP in the ARM's place. Measured: task 24 is
             *             indeed commanded (7 to 34 times depending on the run) and
             *             burst reports are accepted since the burst-id fix, but the
             *             mobile does not camp, so it reselects about every 10 s, and
             *             each reselection does L1-RESET: d_dsp_page = 0 (17 times in
             *             a 65 s run), which wipes the engagement. The DSP never gets
             *             a long window.
             *             What it does NOT fabricate is the result: it sets the
             *             COMMAND, not a_cd, so WATCH-ACD remains an honest judge - if
             *             the DSP writes a_cd under this crutch, the DSP wrote it.
             *   remove  : when the mobile camps and commands the CCCH by itself.
             *
             * It does not fight the ARM: it only fills passes where both write pages
             * are empty (no command in flight), so a real ARM command always wins.
             * 20 log lines.
             */
            if (exec_pc == 0xb01c) {
                static int _ft = -2; static unsigned _ftn = 0;
                if (_ft == -2) {
                    const char *e = calypso_getenv("CALYPSO_FORCE_TASK");
                    _ft = (e && *e) ? (int)strtol(e, NULL, 0) : -1;
                    if (_ft >= 0)
                        fprintf(stderr, "[c54x] FORCE-TASK armed: d_task_md <- %d "
                                "when the ARM commands nothing (CRUTCH — the command "
                                "is fabricated, the RESULT is not)\n", _ft);
                }
                /* A reception command is never a single word. osmocom-bb
                 * calypso/dsp.c:479 has three fields:
                 *     void dsp_load_rx_task(task, burst_id, tsc) {
                 *         db_w->d_task_d      = task;          // word 0
                 *         db_w->d_burst_d     = burst_id;      // word 1
                 *         db_w->d_ctrl_system |= tsc & 0x7;    // word 16
                 *     }
                 * d_task_md (word 4) is only used by FB/SB (prim_fbsb.c:279,379),
                 * where it comes with an NDB parameter (d_fb_mode).
                 *
                 * Layout (T_DB_MCU_TO_DSP, include/calypso/dsp_api.h:82):
                 *     word 0 d_task_d | 1 d_burst_d | 4 d_task_md | 16 d_ctrl_system
                 * Bases: page 0 = 0x0800, page 1 = 0x0814, hence
                 *     d_task_d      0x0800 / 0x0814
                 *     d_burst_d     0x0801 / 0x0815
                 *     d_ctrl_system 0x0810 / 0x0824
                 *
                 * The PAGE is the one the ARM designates: bit 0 of
                 * d_dsp_page = B_GSM_TASK | w_page (dsp.c:471).
                 *
                 * burst_id CYCLES 0,1,2,3: the firmware calls RX NB four times and
                 * only collects the data on the fourth answer (wiki
                 * HardwareCalypsoDSP). TSC: CALYPSO_FORCE_TASK_TSC, default 7 (the
                 * BCC measured on this network).
                 */
                if (_ft >= 0 && s->data[0x0800] == 0 && s->data[0x0814] == 0 &&
                    s->data[0x0804] == 0 && s->data[0x0818] == 0) {
                    static unsigned _fbid = 0;
                    static int _ftsc = -1;
                    if (_ftsc < 0) {
                        const char *t = calypso_getenv("CALYPSO_FORCE_TASK_TSC");
                        _ftsc = (t && *t) ? (int)strtol(t, NULL, 0) : 7;
                    }
                    /* Keep our OWN page counter: d_dsp_page is reset to 0 by
                     * every L1-RESET (30 times per minute, measured), so
                     * reading it back would always yield page 0. The firmware
                     * keeps w_page in ARM RAM and flips it at the end of each
                     * scenario; do the same. */
                    static unsigned _fpg = 0;
                    unsigned pg   = _fpg & 1u;
                    uint16_t base = pg ? 0x0814 : 0x0800;
                    uint16_t ctrl = pg ? 0x0824 : 0x0810;
                    uint16_t bid  = (uint16_t)(_fbid++ & 3u);

                    /* These three writes must hit BOTH data[] and api_ram[]:
                     * for any address inside the API window the DSP reads
                     * api_ram[], not data[]:
                     *     data_read_locked():
                     *       if (addr >= C54X_API_BASE && addr < ...+C54X_API_SIZE)
                     *           v = s->api_ram[addr - C54X_API_BASE];
                     * Writing data[] alone lands the forced task in an array
                     * nobody reads. Measured (LD-TRACE probe):
                     *     pc=0xb05f addr=0x0814 data[addr]=0x0018 val_lue=0x0000
                     * The resolved address is right and data[] does hold 24
                     * (ALLC), yet the read returns 0. The whole measured chain
                     * follows: the dispatcher compares 0 against the constants
                     * 12/30/34, bails out at the first branch to 0xb077, the
                     * index resolution is never reached, index 41 (RX arming,
                     * 0xa5cd) is never requested, and A_CD-WR stays 0.
                     *
                     * This makes the FORCE_TASK crutch above EFFECTIVE; it does
                     * not make it legitimate. */
                    s->data[base + 0] = (uint16_t)_ft;         /* d_task_d      */
                    s->data[base + 1] = bid;                   /* d_burst_d     */
                    s->data[ctrl]    |= (uint16_t)(_ftsc & 7); /* d_ctrl_system */
                    if (s->api_ram) {
                        s->api_ram[base + 0 - C54X_API_BASE] = (uint16_t)_ft;
                        s->api_ram[base + 1 - C54X_API_BASE] = bid;
                        s->api_ram[ctrl - C54X_API_BASE]    |= (uint16_t)(_ftsc & 7);
                    }

                    /* End of scenario. Without it, a page is filled that
                     * nobody opens. Exact port of dsp_end_scenario()
                     * (osmocom-bb calypso/dsp.c:466):
                     *     ndb->d_dsp_page = B_GSM_TASK | w_page;   // announce
                     *     w_page ^= 1;                             // flip
                     *     tpu_dsp_frameirq_enable(); tpu_frame_irq_en(1,1);
                     * B_GSM_TASK = (1 << 1) = 0x0002 (l1_environment.h:249) and
                     * the page is bit 0, so d_dsp_page is 0x0002 or 0x0003.
                     * The third part, the frame interrupt, is already faithful
                     * here: calypso_tpu.c tests TPU_CTRL_DSP_EN then
                     * ICTRL_DSP_FRAME active-low, exactly what the firmware
                     * sets. */
                    s->data[0x08D4] = (uint16_t)(0x0002u | pg);
                    if (s->api_ram) {
                        s->api_ram[0x08D4 - 0x0800] = (uint16_t)(0x0002u | pg);
                    }
                    _fpg ^= 1u;                                /* w_page ^= 1 */

                    if (_ftn++ < 20)
                        fprintf(stderr, "[c54x] FORCE-TASK #%u page=%u d_task_d<-%d "
                                "d_burst_d<-%u tsc=%d d_dsp_page<-0x%04x (end of "
                                "scenario) insn=%u\n", _ftn, pg, _ft, bid, _ftsc,
                                (unsigned)(0x0002u | pg), s->insn_count);
                }
            }

            /* Mutual exclusion: in "init" mode the graft in
             * data_write_locked() does the work and this block must stay
             * quiet, otherwise the two fight each other. */
            static int _at_init = -1;
            if (_at_init < 0) { const char *m = calypso_getenv("CALYPSO_DISPATCH_INSTALL_AT");
                                _at_init = (m && strcmp(m, "init") == 0) ? 1 : 0; }
            if (_di2 >= 0 && !_at_init && exec_pc == 0xb01c) {
                uint16_t _md = s->data[0x0804] ? s->data[0x0804] : s->data[0x0818];
                /* Reinstall on EVERY dispatch of the targeted task, and only
                 * while the slot still holds the plug or our own value: if a
                 * real routine ever installs something else, fall silent
                 * instead of overwriting it. Installing once only would freeze
                 * the handler after the first pass, and firing on any task
                 * would measure the wrong one - task 1 (PM) arrives before task
                 * 5 (FB) - hence _TASK. */
                int _cible = (_ditask < 0) ? (_md != 0) : (_md == (uint16_t)_ditask);
                uint16_t _cur = s->data[0x43d8];
                if (_cible && (_cur == 0xab38 || _cur == (uint16_t)_di2)) {
                    if (_cur != (uint16_t)_di2) {
                        s->data[0x43d8] = (uint16_t)_di2;
                        if (_din2++ < 20)
                            fprintf(stderr, "[c54x] DISPATCH-INSTALL #%u data[0x43d8] "
                                    "0x%04x -> 0x%04x (d_task_md=%u) insn=%u\n",
                                    _din2, _cur, (unsigned)_di2, (unsigned)_md,
                                    s->insn_count);
                    } else {
                        s->data[0x43d8] = (uint16_t)_di2;
                    }
                } else if (_cur != 0xab38 && _cur != (uint16_t)_di2) {
                    static int _dit = 0;
                    if (!_dit++)
                        fprintf(stderr, "[c54x] DISPATCH-INSTALL: a REAL handler "
                                "0x%04x appeared in data[0x43d8] — the crutch "
                                "withdraws, find out who set it\n", _cur);
                }
            }
        }
        /* Pure probes DISPCALL .. B2SEQ-IN. DARAM-DUMP (/dev/shm file read by
         * tools/corr_iq.py) stays outside the switch. */
           /* C54X_SONDES : DISPCALL .. B2SEQ-IN */
        {
            /* DARAM-DUMP (CALYPSO_DARAM_DUMP): writes the correlator input
             * buffer as binary IQ16, so tools/corr_iq.py --src bursts can
             * measure coherence and dphi instead of judging by eye. */
            static int _dd = -1; static FILE *_ddf = NULL; static unsigned _ddn = 0;
            static uint16_t _ddpc = 0x9ac0; static unsigned _ddmax = 200;
            static uint16_t _ddaddr = 0x2a00;   /* recorded base, see CALYPSO_DARAM_DUMP_ADDR */
            if (_dd < 0) {
                const char *e = calypso_getenv("CALYPSO_DARAM_DUMP");
                _dd = (e && *e && strcmp(e, "0")) ? 1 : 0;
                if (_dd) {
                    const char *path = (strcmp(e, "1") == 0) ? "/dev/shm/daram_2a00.cfile" : e;
                    const char *p = calypso_getenv("CALYPSO_DARAM_DUMP_PC");
                    if (p && *p) _ddpc = (uint16_t)strtol(p, NULL, 0);
                    const char *m = calypso_getenv("CALYPSO_DARAM_DUMP_MAX");
                    if (m && *m) _ddmax = (unsigned)atoi(m);
                    /* The recorded base must be configurable: the native
                     * profiles deliver at CALYPSO_BSP_DARAM_ADDR=0x4c00, and a
                     * hard-coded 0x2a00 records a buffer nobody feeds. This
                     * probe writes from the CPU thread, so it is coherent by
                     * construction - unlike the QEMU monitor, which reads
                     * outside that thread while the BSP rewrites the 296 words
                     * during the `xp`, giving coherence around 0.5 and a
                     * drifting FFT peak (two bursts spliced together). */
                    const char *ad = calypso_getenv("CALYPSO_DARAM_DUMP_ADDR");
                    if (ad && *ad) _ddaddr = (uint16_t)strtol(ad, NULL, 0);
                    fprintf(stderr, "[c54x] DARAM-DUMP base=0x%04x "
                            "(CALYPSO_DARAM_DUMP_ADDR)\n", _ddaddr);
                    _ddf = fopen(path, "wb");
                    fprintf(stderr, "[c54x] DARAM-DUMP armed pc=0x%04x max=%u -> %s (%s)\n",
                            _ddpc, _ddmax, path, _ddf ? "ok" : "FOPEN FAILED");
                }
            }
            /* Record only the passes that are searching for FCCH. Without
             * this guard the _ddmax budget is spent during boot, while
             * d_fb_mode (0x08f9) is 0, so the dump never shows the FB phase and
             * reads as "the buffer never contains FCCH".
             * CALYPSO_DARAM_DUMP_ANYMODE=1 records everything. */
            static int _ddany = -1;
            if (_ddany < 0) { const char *e = calypso_getenv("CALYPSO_DARAM_DUMP_ANYMODE");
                              _ddany = (e && atoi(e) > 0) ? 1 : 0; }
            if (_dd && _ddf && exec_pc == _ddpc && _ddn < _ddmax &&
                (_ddany || s->data[0x08f9] != 0)) {
                unsigned char hdr[12];
                unsigned nw = 296;   /* 296 words = 148 I/Q pairs */
                hdr[0]='I'; hdr[1]='Q'; hdr[2]='1'; hdr[3]='6';
                unsigned _fnv = calypso_daram_last_fn;   /* real GSM fn of the last deposit */
                hdr[4]=(unsigned char)(_fnv & 0xff); hdr[5]=(unsigned char)((_fnv >> 8) & 0xff);
                hdr[6]=(unsigned char)((_fnv >> 16) & 0xff); hdr[7]=(unsigned char)((_fnv >> 24) & 0xff);
                hdr[8]=0;
                hdr[9]=(unsigned char)(nw & 0xff); hdr[10]=(unsigned char)((nw >> 8) & 0xff);
                hdr[11]=0;
                fwrite(hdr, 1, 12, _ddf);
                for (unsigned _k = 0; _k < nw; _k++) {
                    uint16_t _v = s->data[_ddaddr + _k];
                    unsigned char _b[2]; _b[0]=(unsigned char)(_v & 0xff); _b[1]=(unsigned char)(_v >> 8);
                    fwrite(_b, 1, 2, _ddf);
                }
                /* DARAM-SANITY: in-run verdict on what was just dumped.
                 * coh = |Sum z[k+1].conj(z[k])| / Sum |z[k+1]||z[k]|;
                 * dphi = arg(Sum ...). The FB kernel wants FCCH at 1 SPS, so
                 * dphi = +pi/2 (+1.571); +0.393 means 4 SPS undecimated, and
                 * the verdict string names the remedy. */
                if (_ddn == 0 || (_ddn % 50) == 0) {
                    double ar = 0, ai = 0, dn = 0, en = 0;
                    unsigned np = nw / 2;
                    for (unsigned _k = 1; _k < np; _k++) {
                        double i0 = (int16_t)s->data[_ddaddr + 2*(_k-1)];
                        double q0 = (int16_t)s->data[_ddaddr + 2*(_k-1) + 1];
                        double i1 = (int16_t)s->data[_ddaddr + 2*_k];
                        double q1 = (int16_t)s->data[_ddaddr + 2*_k + 1];
                        ar += i1*i0 + q1*q0; ai += q1*i0 - i1*q0;
                        dn += sqrt((i0*i0 + q0*q0) * (i1*i1 + q1*q1));
                        en += i1*i1 + q1*q1;
                    }
                    double coh  = dn > 0 ? sqrt(ar*ar + ai*ai) / dn : 0.0;
                    double dphi = atan2(ai, ar);
                    double rms  = np > 1 ? sqrt(en / (double)(np - 1)) : 0.0;
                    double ad   = fabs(dphi);
                    const char *v;
                    if (rms < 1.0)                        v = "EMPTY (buffer not fed)";
                    else if (coh > 0.90 && ad > 1.37 && ad < 1.77)
                        v = (dphi > 0) ? "FCCH @1SPS OK -- this is what the kernel looks for"
                                       : "FCCH @1SPS MIRROR -> CALYPSO_DL_IQ_CONJ=1";
                    else if (coh > 0.90 && ad > 0.29 && ad < 0.49)
                        v = "4 SPS NOT DECIMATED -> CALYPSO_BSP_IQ_DECIM=4 (and FB_IQ_OWNS=0)";
                    else if (coh > 0.90 && ad < 0.29)
                        v = "oversampled (>4 SPS) or not a tone -> check the source";
                    else                                  v = "NOISE/DATA -- not an FCCH tone";
                    static unsigned _prevwr = 0;
                    unsigned _dwr = calypso_daram_wr_count - _prevwr;
                    _prevwr = calypso_daram_wr_count;
                    fprintf(stderr, "[c54x] DARAM-SANITY rec=%u fn=%u deposits_since=%u coh=%.3f "
                            "dphi=%+.3f (%+.2fxpi/2) rms=%.0f : %s%s\n", _ddn,
                            calypso_daram_last_fn, _dwr, coh, dphi, dphi / (M_PI/2), rms, v,
                            _dwr == 0 ? "  [BUFFER FROZEN: no BSP deposit since the previous dump]" : "");
                }
                if (++_ddn >= _ddmax) {
                    fflush(_ddf); fclose(_ddf); _ddf = NULL;
                    fprintf(stderr, "[c54x] DARAM-DUMP done: %u records of %u words\n", _ddn, nw);
                } else if ((_ddn % 20) == 0) {
                    fflush(_ddf);
                    fprintf(stderr, "[c54x] DARAM-DUMP rec=%u\n", _ddn);
                }
            }
        }
        /* [2026-09-23] Sondes pures DETECTOR-RUN .. BOOT-BRANCH. */
           /* C54X_SONDES : DETECTOR-RUN .. BOOT-BRANCH */

        /* INT3-CYCLE-TRACE (CALYPSO_INT3_CYCLE_TRACE=1): records the branch
         * decisions taken during the INT3 ISR cycle. */

        /* SP changes, logged only after init (insn > 490M). */

        /* SP-FLOOR guard plus delta histogram. Trips on the FIRST descent of
         * SP below SP_FLOOR: that snapshot is taken BEFORE the MMR
         * self-corruption (SP lives at MMR data[0x18]), so it captures the
         * cause, not the crash. The running delta histogram identifies leaking
         * call/return pairs (a far push of 2 words against a near pop of 1
         * loses one word per pair). On by default, a few branches per
         * instruction. */
        #define SP_FLOOR 0x0080
        #undef SP_FLOOR

        /* SP observability:
         *   (a) sp_trail[256]  : |delta| > 32 events (scheduler reloads, large
         *                        allocations)
         *   (b) sp_low watermark: every new low, coalesced per PC on powers of
         *                        ten
         * Gated to insn > 33754, i.e. after the normal init stack move
         * 0x9022 -> 0x5ac8.
         * [2026-09-23] Sondes pures (trail/sp_low, SP-CATASTROPHE) derriere
         * l'interrupteur. */
           /* C54X_SONDES : trail/sp_low, SP-CATASTROPHE */
        /* TRAP-OOR firing point: halt at a fixed insn checkpoint and dump the
         * trail plus sp_low, for offline analysis of the whole descent. No PC
         * whitelist and no SP edge can catch the clobber, because it lives in
         * legitimate code. Checkpoint set by CALYPSO_TRAP_CHECKPOINT (default
         * 4200000, just after the SP recovery 0x0008 -> 0x2900 at insn
         * 4.09M). */
        {
            static int trap_armed = -1;
            static int tripped = 0;
            static unsigned checkpoint = 0;
            if (trap_armed < 0) {
                const char *e = cdbg_env("TRAP-OOR"); (void)e;
                /* Forced off: setting s->running = 0 at the checkpoint halted
                 * the DSP under CALYPSO_DEBUG=ALL, and the analysis it served
                 * is resolved. */
                trap_armed = 0;
                const char *c = calypso_getenv("CALYPSO_TRAP_CHECKPOINT");
                checkpoint = (c && *c) ? (unsigned)strtoul(c, NULL, 0) : 4200000u;
            }
            if (trap_armed && !tripped && s->insn_count >= checkpoint) {
                tripped = 1;
                dsp_trap_dump(s, exec_pc, exec_op, sp_before, "CHECKPOINT");
                s->running = 0;
            }
        }

        /* DUAL-OP-INTERPRET diagnostic. Compares the decoder's AR field
         * interpretation (3-bit fields) with the SPRU172C dual-operand
         * encoding (2-bit AR fields plus an offset of 2, AR2..AR5 only). When
         * the two disagree on which AR is used and SP-CATASTROPHE has just
         * fired, the encoding is the suspect. 100 entries. */

        /* Snapshot the just-executed PC/op into C54xState so other
         * tracers (in particular INTM-TRANS at top of next iteration)
         * can attribute post-instruction state changes to the cause. */
        s->last_exec_pc = exec_pc;
        s->last_exec_op = exec_op;


        /* RPT: after executing an instruction while a repeat is active,
         * re-execute the SAME instruction (do not advance PC) until the count
         * reaches 0. */
        if (s->rpt_active && !s->idle) {
            /* RPT #k repeats the next instruction k+1 times (TI SPRU172C).
             * The RPT handler sets rpt_active = 1, advances the PC and returns;
             * this block runs immediately afterwards with rpt_active already
             * true, so without the guard below the RPT instruction itself would
             * consume one repetition and the repeated instruction would run
             * only k times.
             *
             * Measured (READA-ITER probe on the table loader at 0xb4c4):
             *     rpt #0x02 ; reada *AR1+
             *     #1 addr=0x43d5 rpt_count=1   <- should be 2
             *     #2 addr=0x43d6 rpt_count=0
             *     (no #3)      -> data[0x43d7] NEVER initialised
             * The first loop of the same loader, `rpt #0x4d`, writes
             * 0x4387..0x43d3 = 77 words = k, whereas k+1 = 78 would reach
             * 0x43d4. Both loops are short by exactly one copy.
             *
             * Scope: EVERY RPT loop of the firmware, including the block copy
             * `rpt #0x0b ; mvdd` that feeds a_cd[3..14], which copied only 11
             * of the 12 L2 payload words. Handling it here, once, covers every
             * form (RPT #k8, #lk, Smem, RPTZ).
             *
             * This is not an error in the computation of rpt_count - the eight
             * setters are correct - it is the loop consuming one iteration too
             * many. */
            if (!rpt_was_active) {
                /* The instruction just executed IS the RPT, so it must
                 * not consume a repetition. The handler already advanced
                 * the PC, so loop again without decrementing. */
                s->cycles++;
                executed++;
                continue;
            }
            if (s->rpt_count > 0) {
                s->rpt_count--;
                /* Don't advance PC — re-execute same instruction next cycle */
                s->cycles++;
                executed++;
                if (s->rpt_count == 0) {
                    static int rpt_done_log = 0;
                    if (rpt_done_log < 10)
                        C54_LOG("RPT DONE PC=0x%04x op=0x%04x count_was=%d", s->pc, prog_fetch(s, s->pc), 0);
                    rpt_done_log++;
                }
                continue;
            } else {
                s->rpt_active = false;
                s->par_set = false;
            }
        }

        if (consumed > 0)
            s->pc += consumed;
        s->pc &= 0xFFFF;  /* the C54x PC is 16 bits (23 with XPC, but it wraps at 16) */
        /* consumed == 0 means PC was set by branch */

        /* SP-CORRUPT watchpoint: which instruction takes SP out of the valid
         * stack range [0x5900, 0x5c00]? One observed derail is 0xa58d leaving
         * SP = 0xc905 after a POPD. Logs the first inside -> outside
         * transition, whose pc/op is the culprit. */
        {
            static uint16_t g_wp_prev_sp = 0x5ac8;
            if ((s->sp < 0x5900 || s->sp > 0x5c00) &&
                (g_wp_prev_sp >= 0x5900 && g_wp_prev_sp <= 0x5c00)) {
                static unsigned wpn = 0;
                if (wpn++ < 20)
                    fprintf(stderr, "[c54x] SP-CORRUPT pc=0x%04x op=0x%04x sp 0x%04x -> 0x%04x insn=%u\n",
                            exec_pc, exec_op, g_wp_prev_sp, s->sp, s->insn_count);
                /* ANNEAU-EXEC + registers dump, first 3 SP-CORRUPT.
                 * insn_count == 0 is the reset artefact (g_wp_prev_sp starts at
                 * 0x5ac8, the reset sets SP=0x1100): excluded. */
                static unsigned wpd = 0;
                if (s->insn_count > 0 && wpd < 3) {
                    wpd++;
                    sp_corrupt_vidage(s, exec_pc, g_wp_prev_sp,
                                      g_c54x_it_prises != it_avant);
                }
            }
            g_wp_prev_sp = s->sp;
        }

        /* On-chip TIMER0 tick: the missing clock. Go-live arms IMR bit 4
         * (TINT, vec 20) and waits for the timer, but the TIM/PRD/TCR
         * registers alone never decrement, so TINT never fires. TIM is ticked
         * here (through the TDDR prescaler) once per instruction; on underflow
         * it reloads from PRD and fires TINT. Gate CALYPSO_DSP_TIMER_OFF for
         * A/B, on by default. The firmware starts the timer (clearing TSS) and
         * configures PRD/TDDR. */
        {
            {
                /* @BEQUILLE - TINT0_PERINSN  (CALYPSO_TINT0_PERINSN, EXISTS, default OFF)
                 *   masks   : the absence of a DSP time base. Fires TINT every 2000
                 *             insns, unrelated to the TDMA cadence.
                 *   remove  : superseded by the faithful TIMER0 tick just below.
                 *   TRAP    : this code IS executed; only the absence of the environment
                 *             variable keeps it quiet.
                 */
                static int _t0pi = -1; if (_t0pi < 0) _t0pi = calypso_getenv("CALYPSO_TINT0_PERINSN") ? 1 : 0;
        if (_t0pi) {
                    static unsigned _t0c = 0;
                    if (++_t0c >= 2000) { _t0c = 0; c54x_fire_tint(s); }
                }
            }
            static int _tmr = -1;
            if (_tmr < 0) _tmr = calypso_getenv("CALYPSO_DSP_TIMER_OFF") ? 0 : 1;
            /* @BEQUILLE - TINT0_MASTER  (CALYPSO_TINT0_MASTER, EXISTS, default OFF
             *              outside the WIRE profile - calypso.env/wire.env only set it
             *              under CALYPSO_WIRE=1)
             *   masks   : the ROM's TIMER0 configuration (TCR/PRD). The firmware stops the
             *             timer (TSS=1) in an init that never runs, so PRD is forced to
             *             0xFFFF and TIM is ticked DESPITE TSS. On real hardware TINT0 is
             *             the TDMA master clock.
             *   remove  : when the ROM's TIMER0 init sequence executes (TCR programmed,
             *             TSS=0).
             */
            static int _t0master = -1;
            if (_t0master < 0) _t0master = calypso_gate("CALYPSO_TINT0_MASTER", 0);
            /* Under TINT0_MASTER the ROM is modelled as having configured and
             * started the timer, so TIM ticks despite TSS. With PRD left at its
             * reset value the underflow comes every ~65536 insns, which is
             * about one TDMA frame at 13 MHz. The underflow fires TINT through
             * c54x_fire_tint(), which HONOURS the IMR - nothing is forced. */
            if (_t0master && s->data[PRD_ADDR] == 0) s->data[PRD_ADDR] = 0xFFFF;
            if (_tmr && (_t0master || !(s->data[TCR_ADDR] & TCR_TSS))) {
                if (s->timer_psc == 0) {
                    s->timer_psc = s->data[TCR_ADDR] & TCR_TDDR_MASK;
                    if (s->data[TIM_ADDR] == 0) {
                        s->data[TIM_ADDR] = s->data[PRD_ADDR];
                        static unsigned _tn = 0;
                        if (_tn++ < 8)
                            fprintf(stderr, "[c54x] DSP-TIMER TINT fire "
                                    "PRD=0x%04x TDDR=%u IMR=0x%04x INTM=%d insn=%u\n",
                                    s->data[PRD_ADDR], (unsigned)(s->data[TCR_ADDR] & TCR_TDDR_MASK),
                                    s->imr, (s->st1 & ST1_INTM) ? 1 : 0, s->insn_count);
                        c54x_fire_tint(s);   /* SPRU131 5.1: TINT = bit 3 / vec 19 */
                    } else {
                        s->data[TIM_ADDR]--;
                    }
                } else {
                    s->timer_psc--;
                }
            }
        }

        /* BRANCH-TRACE: consumed == 0 means the PC was set by a TAKEN branch,
         * call or return, since a sequential instruction goes through
         * `s->pc += consumed` above. Logs EVERY taken control transfer in the
         * boot/init window (insn < 6000), filtering out the PC=0 storm, with
         * the site, the branch opcode, the target and the condition state (TC,
         * A == 0, A, ARx, IMR, INTM). The point is to see WHICH conditional
         * branch diverts the firmware from installing vectors and enabling
         * interrupts into the idle guard. It discriminates (a) a taken BC/BANZ
         * whose target short-circuits the IPTR write, which is then never
         * reached, from (b) the code reaching that write with no effect, which
         * would be an MMR bug. 700 lines. */

        /* Delayed-branch slot countdown, counted in WORDS, not instructions.
         * A delayed branch (RCD, CALLD, RETD, BD, CCD) sets delayed_pc and
         * delay_slots = 2; the following instructions execute as pipeline
         * slots, and the branch commits by forcing PC to delayed_pc once the
         * two words are done.
         *
         * Per SPRU172C the C54x ALWAYS has 2 words of delay: one 2-word
         * instruction OR two 1-word instructions. Decrementing once per
         * instruction executes only ONE delay-slot instruction, which is right
         * for a single 2-word slot (STM #k) but SKIPS the second of two 1-word
         * slots. When that second instruction is a PSHM/PSHD (PROM0 sites
         * 0xb53a, 0xc9a2, 0xcaab, the power-scan code the mobile runs during
         * cell search), the push is lost: ~58 words of cumulative over-pop,
         * POPM ST0 at 0x94f3 picks up the orphan 0x80fd, DP becomes 0x0fd, the
         * dispatcher at 0x8341 reads a garbage LUT, CALAD 0x70c3 is a
         * self-CALA, 0x70c4 (28868) lands in d_fb_det/a_pm, and rxlev/TOA are
         * poisoned into NO_CELL_FOUND. See doc/SP_CATASTROPHE_70c4_SEQUENCE.
         *
         * So decrement by the number of WORDS executed (consumed), and do NOT
         * count the arming iteration (ds_before == 0 is the branch itself; the
         * delay starts with the next instruction). */
        const uint16_t pc_sequentiel = (uint16_t)s->pc;   /* PC after `s->pc += consumed`, before any delayed commit */
        if (s->delay_slots > 0) {
            if (ds_before == 0) {
                /* The delayed branch's own iteration: decrement nothing;
                 * delay_slots (= 2) counts WORDS. */
            } else {
                int wexec = (consumed > 0) ? consumed : 1;
                if (s->delay_slots > wexec) s->delay_slots -= wexec;
                else                        s->delay_slots = 0;
                if (s->delay_slots == 0)
                    s->pc = s->delayed_pc;
            }
        }


        /* === RPTB (block repeat) end-of-body check ===
         * Must run AFTER PC advance and delayed-branch settle so the
         * redirect to RSA is the final word on s->pc for this iteration.
         * Triggers when PC has overshot REA (= reached REA+1 or beyond,
         * accounting for 2-word instructions at the body's tail). Skip
         * during RPT (single-instruction repeat has priority).
         *
         * [2026-10-03] Only a SEQUENTIAL step that crosses REA loops back: the
         * instruction just executed started at or before REA, the PC was
         * advanced by its own words (no taken branch, no delayed commit), and
         * now lies past REA. A call or branch to a target beyond REA does not
         * end the block on the C54x. The old `pc >= rea + 1` did: in the CHED
         * speech-quality loop (PROM0 `rptb 0x9b2a` at 0x9ad3), `calad b` to
         * the 0x9b2c table (`retd ; stl b,@0x62`) restarted the block at RSA
         * instead of calling, skipping the rest of the body (0x9ae6..0x9b2a)
         * on every iteration: the SD values tested against d_sd_min_thr_tchfs
         * were never computed, and B_BFI was set on 100 % of the speech
         * frames. CALYPSO_RPTB_GE=1 restores the old test. */
        /* [2026-12-03] A CALL THAT IS THE LAST INSTRUCTION OF THE BLOCK. The hardware compares
         * the fetch address with REA: once the last word of the block is fetched, the next
         * address is RSA (or REA+1 when BRC is exhausted), whatever the instruction does. A call
         * ending exactly at REA therefore comes back INTO the loop. The sequential test below
         * never saw it (the call leaves the block, its RET lands on REA+1 non-sequentially): the
         * block ran ONCE. That is the read loop of the osmocom-bb DSP dumper (bl_stage3.S,
         * `rptb ; call drom_read_xplt` / `prom_read_xplt`): one word copied per block, the rest of
         * the API RAM stale, a "ROM dump" without any relation to the ROM. Here the return
         * address just pushed (REA+1) becomes RSA and BRC is counted down, or the block ends.
         * CALYPSO_RPTB_CALL_FIN=0 restores the previous behaviour. */
        {
            static int call_fin = -1;
            if (call_fin < 0) { const char *e = getenv("CALYPSO_RPTB_CALL_FIN"); call_fin = (e && *e == '0') ? 0 : 1; }
            if (call_fin && s->rptb_active && !s->rpt_active && consumed == 0 &&
                exec_pc <= s->rea &&
                s->data[s->sp] == (uint16_t)(s->rea + 1)) {
                const uint16_t opx = prog_fetch(s, exec_pc);
                const int mots = (opx == 0xF074 || (opx & 0xFF00) == 0xF900) ? 2
                               : (opx == 0xF4E3 || opx == 0xF5E3) ? 1 : 0;
                if (mots && (uint16_t)(exec_pc + mots - 1) == s->rea) {
                    if (s->brc > 0) {
                        s->brc--;
                        s->data[s->sp] = s->rsa;
                    } else {
                        s->rptb_active = false;
                        s->st1 &= ~ST1_BRAF;
                    }
                }
            }
        }
        static int rptb_ge = -1;
        if (rptb_ge < 0) { const char *e = getenv("CALYPSO_RPTB_GE"); rptb_ge = (e && *e == '1') ? 1 : 0; }
        const bool rptb_fin = rptb_ge
            ? (s->pc >= s->rea + 1)
            : (consumed > 0 && (uint16_t)s->pc == pc_sequentiel &&
               exec_pc <= s->rea && (uint16_t)s->pc > s->rea);
        if (s->rptb_active && !s->rpt_active && rptb_fin) {
            static int rptb_log = 0;
            if (rptb_log < 20) {
                C54_LOG("RPTB redirect PC=0x%04x→RSA=0x%04x REA=0x%04x BRC=%d",
                        s->pc, s->rsa, s->rea, s->brc);
                rptb_log++;
            }
            if (s->brc > 0) {
                s->brc--;
                s->pc = s->rsa;
            } else {
                s->rptb_active = false;
                { static int _re=0;
                  if (_re<50) {
                    C54_LOG("RPTB EXIT PC=0x%04x RSA=0x%04x REA=0x%04x insn=%u SP=0x%04x",
                            s->pc, s->rsa, s->rea, s->insn_count, s->sp);
                    _re++;
                  }
                }
                s->st1 &= ~ST1_BRAF;
            }
        }

        s->cycles++;
        s->insn_count++;

        executed++;

        /* SP-LEDGER: periodic dump to check that net_words tends to 0 over a
         * long run - the push/pop balance metric. About one compare per
         * instruction. */

        /* Yield throttle (CALYPSO_DSP_YIELD=N). The c54x runs synchronously
         * inside tdma_tick on the main thread; every N instructions c54x_run
         * returns so the main loop can pump I/O (osmocon) and then deliver
         * interrupts to the DSP.
         *   small N = frequent yields = fast osmocon, slower DSP
         *   large N or 0 = rare yields or off, the DSP keeps the whole budget
         *
         * The break MUST happen at a clean boundary: after `s->pc += consumed`
         * AND after the delay slots have committed (delay_slots == 0).
         * Otherwise (a) the current instruction is re-executed on re-entry,
         * double-popping, and (b) an interrupt delivered by the main loop would
         * land in the middle of a RETD/RCD delay slot and corrupt the deferred
         * return. Both lead to SP over-pop, garbage DP and the self-CALA at
         * 0x70c3. */
        {
            static int dsp_yield = -1;
            if (dsp_yield < 0) {
                const char *e = calypso_getenv("CALYPSO_DSP_YIELD");
                /* Default 32768 (2^15): the empirically tuned DSP / osmocon
                 * interrupt cadence, on by default. Only an explicit
                 * CALYPSO_DSP_YIELD=0 turns it off. */
                dsp_yield = (e && *e) ? atoi(e) : 32768;
                if (dsp_yield < 0) dsp_yield = 0;
                fprintf(stderr, "[c54x] CALYPSO_DSP_YIELD = %d insn/yield %s\n",
                        dsp_yield, dsp_yield ? "(throttle ON)" : "(OFF, legacy)");
            }
            /* Yield only at an INTERRUPTIBLE point. The yield hands control to
             * the main loop, which delivers the interrupt to the DSP, and on a
             * real C54x an interrupt is only taken with INTM=0, outside a
             * critical section. Breaking on a plain instruction counter lands
             * in the middle of a dispatch sequence (INTM=1, DP inherited before
             * the LDP), and the interrupt on resume then corrupts DP/ST0,
             * giving a CALAD into the LUT (the 0x9207 wedge) or a self-CALA.
             *
             * The guards are the four non-interruptible states of the C54x:
             *   delay_slots == 0 : not inside a delayed branch (RETD/RCD/CALLD/BD)
             *   !rpt_active      : not inside an RPT - a single repeat is NOT
             *                      interruptible on hardware until RC is
             *                      exhausted, whereas RPTB is
             *   INTM == 0        : interruptible, outside a critical section
             *   plus the break happening after the PC and delay commit, so
             *   never mid-instruction
             * The hard cap at 4x forces a yield when INTM stays 1 abnormally
             * long, to avoid starving the main loop; that case is traced
             * below. */
            if (dsp_yield > 0 && s->delay_slots == 0 && !s->rpt_active &&
                ((executed >= (unsigned)dsp_yield && !(s->st1 & ST1_INTM)) ||
                 executed >= (unsigned)dsp_yield * 4u)) {
                /* Evidence for the gate: log the first breaks and every
                 * cap-forced break (INTM=1, tolerated but illegal). Never
                 * seeing a cap-forced break over N runs while 0x9207
                 * disappears proves the gate rather than merely observing
                 * it. */
                break;   /* clean, interruptible boundary: the main loop serves I/O and interrupts */
            }
        }
    }
    return executed;
}

/* ================================================================
 * ROM loader
 * ================================================================ */



/* ================================================================
 * Init / Reset / Interrupts
 * ================================================================ */

C54xState *c54x_init(void)
{
    C54xState *s = calloc(1, sizeof(C54xState));
    if (!s) return NULL;
    c54x_sondes_resoudre();   /* switch of the pure probes */
    return s;
}

void c54x_set_api_ram(C54xState *s, uint16_t *api_ram)
{
    s->api_ram = api_ram;
}

void c54x_set_initial_pc(C54xState *s, uint32_t pc)
{
    s->pc = pc;
    s->blob_loaded = true;
    C54_LOG("set_initial_pc: PC=0x%05x (blob_loaded=1)", pc);
}

/* ==========================================================================
 * c54x early boot. Only active under CALYPSO_DSP_RUN_C54X; it forces no
 * mailbox value, only WHEN the DSP boots.
 *
 * Ordering matters. The ARM posts its bootloader command (data[0x0fff] = cmd
 * 2 or 4, data[0x0ffe] = entry) as early as fn=0, +0.073 s. If the DSP boots
 * after that, its IDLE init at 0xb419 (`ST #1, *0xfff`) OVERWRITES that
 * 0x0002 and it spins for ever in 0xb41c. Booting here, at machine init and
 * therefore BEFORE the ARM vCPU runs, the DSP sets its IDLE and parks in
 * 0xb41c BEFORE the ARM write: 0xb419 does not run again (the PC persists
 * across wake-ups), the command survives, and the first wake-up consumes it.
 * ========================================================================== */
bool g_c54x_early_booted;

void c54x_early_boot(C54xState *s)
{
    static int run_c54x = -1;
    if (run_c54x < 0) {
        const char *e = calypso_getenv("CALYPSO_DSP_RUN_C54X");
        run_c54x = (e && *e == '1') ? 1 : 0;
    }
    if (!s || !run_c54x) {
        return;
    }

    uint16_t pc0 = s->pc;
    s->running = true;
    c54x_run(s, 2000);   /* reset (0xff80) -> 0xb419 (sets IDLE) -> park at 0xb41c */
    if (s->pc >= 0xb41c && s->pc <= 0xb428) {
        g_c54x_early_booted = true;   /* suppresses the re-reset in calypso_trx.c */
        fprintf(stderr, "[c54x-earlyboot] PARK pc=0x%04x (from 0x%04x) insn=%u "
                "data[0x0fff]=0x%04x data[0x0ffe]=0x%04x (expected IDLE 0x0001)\n",
                s->pc, pc0, s->insn_count, s->data[0x0fff], s->data[0x0ffe]);
    } else {
        fprintf(stderr, "[c54x-earlyboot] WARN not parked pc=0x%04x insn=%u "
                "-> execution continue\n", s->pc, s->insn_count);
    }
}

bool c54x_early_booted(void)
{
    return g_c54x_early_booted;
}

/* Current DSP mission, read from the API RAM:
 *   d_task_md, page 0 = data[0x0804], page 1 = data[0x0818]. */
uint16_t c54x_task_md(C54xState *s)
{
    if (!s) {
        return 0;
    }
    uint16_t md = s->data[0x0804];
    return md ? md : s->data[0x0818];
}

int c54x_load_blob_daram(C54xState *s, const char *path, uint16_t daram_addr)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        C54_LOG("load_blob_daram: cannot open '%s'", path);
        return -1;
    }
    int words = 0;
    uint32_t addr = daram_addr;
    uint8_t buf[2];
    while (addr < C54X_DATA_SIZE && fread(buf, 1, 2, f) == 2) {
        uint16_t w = buf[0] | ((uint16_t)buf[1] << 8);
        s->data[addr] = w;
        if (s->api_ram &&
            addr >= C54X_API_BASE && addr < C54X_API_BASE + C54X_API_SIZE)
            s->api_ram[addr - C54X_API_BASE] = w;
        addr++;
        words++;
    }
    fclose(f);
    C54_LOG("load_blob_daram: %d words at DARAM[0x%04x..0x%04x] from %s",
            words, daram_addr, addr - 1, path);
    return words;
}

int c54x_load_section(C54xState *s, const char *path,
                      uint32_t start_addr, bool is_program)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        C54_LOG("load_section: cannot open '%s'", path);
        return -1;
    }
    uint16_t *mem = is_program ? s->prog : s->data;
    uint32_t limit = is_program ? C54X_PROG_SIZE : C54X_DATA_SIZE;
    int words = 0;
    uint32_t addr = start_addr;
    uint8_t buf[2];
    while (addr < limit && fread(buf, 1, 2, f) == 2) {
        uint16_t w = buf[0] | ((uint16_t)buf[1] << 8);
        mem[addr] = w;
        if (!is_program && s->api_ram &&
            addr >= C54X_API_BASE && addr < C54X_API_BASE + C54X_API_SIZE)
            s->api_ram[addr - C54X_API_BASE] = w;
        addr++;
        words++;
    }
    fclose(f);
    C54_LOG("load_section: %d words at %s[0x%05x..0x%05x] from %s",
            words, is_program ? "prog" : "data",
            start_addr, addr - 1, path);
    return words;
}

int c54x_load_registers(C54xState *s, const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        C54_LOG("load_registers: cannot open '%s'", path);
        return -1;
    }
    int words = 0;
    uint8_t buf[2];
    /* First 0x20 words = MMR page → reset-override buffer (applied in
     * c54x_reset). Remaining words (0x20..0x5F = low scratch DARAM) →
     * data[] directly, like a section load. */
    while (words < C54X_DATA_SIZE && fread(buf, 1, 2, f) == 2) {
        uint16_t w = buf[0] | ((uint16_t)buf[1] << 8);
        if (words < 0x20)
            s->reg_init[words] = w;
        else
            s->data[words] = w;
        words++;
    }
    fclose(f);
    if (words >= 0x20)
        s->reg_init_valid = true;
    C54_LOG("load_registers: %d words from %s (MMR reset override %s)",
            words, path, s->reg_init_valid ? "ON" : "OFF (file too short)");
    return words;
}

void c54x_reset(C54xState *s)
{
    s->idle_vu = false;
    g_boot_trace = 50;
    s->blob_loaded = false;  /* explicit reset exits dsp-blob fixture mode */
    s->a = 0; s->b = 0;   /* mode c54x is a clean datasheet reset: A = B = 0.
                           * The snapshot has BL=0x60, applied in bin mode only. */
    /* Register reset state. The hard-coded values below are mode "c54x": a
     * clean datasheet reset, with the critical fields aligned on the silicon
     * snapshot and the benign or garbage ones at 0. The three modes selected
     * further down are orthogonal:
     *   c54x   = these hard-coded values only, independent of any file
     *   bin    = calypso_dsp.Registers.bin overrides everything, verbatim
     *            (the default)
     *   hybrid = bin for the operational registers, clean values forced for
     *            the critical ones (IFR=0, BRC/RSA/REA=0)
     *
     * The .bin is a mid-execution snapshot, taken after the bootloader
     * handshake. Field by field, judged on whether the value makes sense AT
     * RESET:
     *
     *   MMR        value                 class       note
     *   IMR  0x00  0x52FD                critical    IRQ mask, identical in 3 dumps
     *   IFR  0x01  0x0008                benign      INT3 pending; masked by INTM=1
     *   ST0  0x06  0x181F                critical    DP=0x1F
     *   ST1  0x07  0x2900                critical    INTM/SXM/XF
     *   A    08-0a 0x000000              ok
     *   B    0b-0d 0x000060              benign      BL=0x60, reloaded before use
     *   T    0x0E  0x0000                ok
     *   TRN  0x0F  0xFF75                benign      Viterbi, neutral at reset
     *   AR0  0x10  0x5AAD                load-bearing, see below
     *   AR1-5 11-15 invariant            critical    identical in 3 dumps (API RAM...)
     *   AR6  0x16  0xBAE6                benign      reloaded before use
     *   AR7  0x17  0x1E44                benign      likewise
     *   SP   0x18  0x1100                critical    post-handshake stack
     *   BK   0x19  0xFFF6                critical    circular buffer
     *   BRC  0x1A  0x8FD7                garbage     leftover of an RPTB in flight
     *   RSA  0x1B  0xD9EC                garbage     rptb_active is false at reset
     *   REA  0x1C  0xBBEF                garbage
     *   PMST 0x1D  0xFFA8                critical    IPTR=0x1FF, MP_MC, OVLY, DROM
     *   XPC  0x1E  0x0000                never overridden (runtime page, vector fetch)
     *
     * The critical fields (SP/ST0/ST1/PMST/IMR/AR1-5/BK) are identical between
     * the snapshot and the hard-coded values and are what drives the reset.
     *
     * AR values follow the silicon spec (doc/datasheets/README.md section 3),
     * cross-checked against 3 ROM dumps (3311/3416/3606) plus the local
     * osmocom dump:
     *   AR1=0x005F, AR2=0x0813, AR3=0x0014, AR4=0x0003, AR5=0x0014 (invariant)
     *   BK=0xFFF6
     *   AR6, AR7: no documented invariant, left at 0
     * A blanket memset to 0 is wrong: with AR2=0, the STL A,*AR2 at PC=0x9ac0
     * writes mem[0x00] = IMR, clearing it, which masks every FRAME/BRINT0
     * interrupt and leaves the DSP stuck in df9x. */
    memset(s->ar, 0, sizeof(s->ar));
    s->ar[0] = 0x5AAD;  /* silicon value. AR0 is read before being written at
                         * insn=1 (PC=0xb410, ORM data[*AR0]), shown by the
                         * AR-FIRSTUSE probe, so the reset value is
                         * load-bearing: the "neutral" 0xFF75 from the local
                         * dump made c54x and bin modes diverge on the very
                         * first boot instruction. */
    s->ar[1] = 0x005F;
    s->ar[2] = 0x0813;  /* API RAM pointer; 0 here clobbers the IMR */
    s->ar[3] = 0x0014;
    s->ar[4] = 0x0003;
    s->ar[5] = 0x0014;
    s->t = 0; s->trn = 0;   /* TRN=0; the snapshot has 0xff75, neutral at reset */
    s->sp = 0x1100; s->bk = 0xFFF6;  /* SP and BK aligned with silicon: 3 ROM dumps
                                 * (3311/3416/3606) plus the local one all show
                                 * SP=0x1100 after the bootloader handshake. The
                                 * firmware repoints it to its own stack (0x5AC8
                                 * observed) through its init sequence, as on real
                                 * silicon. Starting at 0x5AC8 short-circuits that
                                 * re-init and is the suspected root of the AR5/SP
                                 * overlap clobber at mem[0x3fbe].
                                 * See doc/datasheets/README.md sections 3-4. */
    /* BRC/RSA/REA = 0, the clean datasheet reset. The snapshot captures
     * leftovers of an RPTB in flight (BRC=0x8fd7 RSA=0xd9ec REA=0xbbef), which
     * are meaningless at reset and applied in bin mode only. rptb_active is
     * false (set below), so these registers are not consulted until an RPTB
     * reloads them. */
    s->brc = 0; s->rsa = 0; s->rea = 0;
    /* MMR reset values aligned with Calypso silicon (3 FreeCalypso ROM dumps
     * plus the local one). See doc/datasheets/README.md section 3. */
    s->st0  = 0x181F;                              /* DP=0x01F per silicon */
    s->st1  = ST1_INTM | ST1_SXM | ST1_XF;         /* 0x2900: INTM=1, SXM=1, XF=1 */
    s->pmst = 0xFFA8;                              /* IPTR=0x1FF, MP_MC=1, OVLY=1, DROM=1 */
    s->imr = 0x52FD;                               /* aligned with the local osmocom dump,
                                                    * post bootloader handshake. IMR=0 masks
                                                    * every interrupt: IRQ #2..#10 were seen
                                                    * with INTM=1 IMR=0x0000 IFR=0x28, so no
                                                    * handler ran, no dispatcher flag was
                                                    * written, and the DSP looped in df9x. */
    s->ifr = 0;        /* clean datasheet reset; the snapshot has 0x0008 (INT3
                        * pending), applied in bin mode only, and neutral
                        * anyway since INTM=1 masks it. */
    s->xpc = 0;
    /* Register reset mode selector, env CALYPSO_DSP_REG_MODE:
     *   "c54x"   -> the hard-coded values above ONLY; a loaded .bin is ignored
     *   "bin"    -> calypso_dsp.Registers.bin overrides everything, verbatim
     *   "hybrid" -> the .bin for the validated operational registers, but the
     *               clean values for the fields the .bin gets wrong at reset:
     *                 IFR         : leftover pending interrupt -> 0
     *                 BRC/RSA/REA : garbage from an RPTB in flight -> 0
     * The default is "bin" when a .bin is loaded, otherwise necessarily the
     * hard-coded values. Read once; reset is called twice (boot and
     * DSP_DL_STATUS_READY). */
    {
        static int reg_mode = -1;  /* 0=c54x 1=bin 2=hybrid */
        if (reg_mode < 0) {
            const char *e = calypso_getenv("CALYPSO_DSP_REG_MODE");
            if      (e && !strcasecmp(e, "c54x"))   reg_mode = 0;
            else if (e && !strcasecmp(e, "hybrid")) reg_mode = 2;
            else                                    reg_mode = 1; /* "bin"/default */
            C54_LOG("reset: CALYPSO_DSP_REG_MODE=%s → mode=%s",
                    e ? e : "(unset)",
                    reg_mode == 0 ? "c54x(hardcode)" :
                    reg_mode == 2 ? "hybrid" : "bin");
        }
        if (s->reg_init_valid && reg_mode != 0) {
            const uint16_t *r = s->reg_init;
            /* Operational registers, common to bin and hybrid */
            s->imr  = r[0x00];
            s->st0  = r[0x06];
            s->st1  = r[0x07];
            s->a    = ((int64_t)(r[0x0a] & 0xFF) << 32) |
                      ((uint32_t)r[0x09] << 16) | r[0x08];
            s->b    = ((int64_t)(r[0x0d] & 0xFF) << 32) |
                      ((uint32_t)r[0x0c] << 16) | r[0x0b];
            s->t    = r[0x0e];
            s->trn  = r[0x0f];
            for (int i = 1; i < 8; i++)   /* AR1..AR7; AR0 is handled below */
                s->ar[i] = r[0x10 + i];
            s->sp   = r[0x18];
            s->bk   = r[0x19];
            s->pmst = r[0x1d];
            if (reg_mode == 1) {
                /* Pure bin: the .bin verbatim, nothing forced. The snapshot
                 * IS the silicon state, so it is taken whole - forcing
                 * IFR/BRC/RSA/REA to 0 here would throw away real silicon
                 * state, INT3 pending in particular. rptb_active is false (set
                 * below), so BRC/RSA/REA are not consulted until an RPTB
                 * reloads them. */
                s->ifr   = r[0x01];
                s->ar[0] = r[0x10];
                s->brc   = r[0x1a];
                s->rsa   = r[0x1b];
                s->rea   = r[0x1c];
            } else { /* hybrid: operational registers from the .bin, critical
                      * fields forced to the clean datasheet values. */
                s->ifr   = 0x0000;   /* no interrupt pending at reset */
                s->ar[0] = r[0x10];  /* AR0 from the silicon snapshot, not a
                                      * hard-coded value: it is read before
                                      * being written at insn=1. */
                s->brc   = 0x0000;
                s->rsa   = 0x0000;
                s->rea   = 0x0000;
            }
            /* XPC is never overridden: it is a runtime page register, and the
             * reset vector fetch at IPTR*0x80 must come from page 0. */
            C54_LOG("reset: dsp-registers %s applied (SP=0x%04x PMST=0x%04x "
                    "ST0=0x%04x ST1=0x%04x IMR=0x%04x IFR=0x%04x AR0=0x%04x "
                    "BRC=0x%04x RSA=0x%04x REA=0x%04x)",
                    reg_mode == 2 ? "HYBRID" : "BIN",
                    s->sp, s->pmst, s->st0, s->st1, s->imr, s->ifr, s->ar[0],
                    s->brc, s->rsa, s->rea);
        } else {
            C54_LOG("reset: registers = hardcoded C (c54x mode or no .bin) "
                    "SP=0x%04x PMST=0x%04x IMR=0x%04x IFR=0x%04x AR0=0x%04x",
                    s->sp, s->pmst, s->imr, s->ifr, s->ar[0]);
        }
    }
    s->timer_psc = 0;
    s->data[TCR_ADDR] = TCR_TSS;  /* Timer stopped at reset (TSS=1) per HW spec */
    s->data[TIM_ADDR] = 0xFFFF;   /* TIM = max at reset */
    s->data[PRD_ADDR] = 0xFFFF;   /* PRD = max at reset */
    s->rpt_active = false;
    s->rptb_active = false; { static int _re=0; if (_re<50) { C54_LOG("RPTB EXIT PC=0x%04x RSA=0x%04x REA=0x%04x insn=%u SP=0x%04x", s->pc, s->rsa, s->rea, s->insn_count, s->sp); _re++; } }
    s->idle = false;
    s->running = true;
    s->cycles = 0;
    s->insn_count = 0;
    s->unimpl_count = 0;

    /* Boot ROM MVPD: copy PROM0 code to DARAM overlay.
     * On real Calypso, the internal boot ROM copies PROM0[0x7080..0x9FFF]
     * to DARAM data[0x0080..0x27FF] before jumping to user code.
     * This populates the DARAM code overlay that the DSP executes with OVLY=1.
     *
     * On real silicon, DARAM and API RAM share one physical memory in the
     * range 0x0800-0x27FF (DSP-words). Mirror the copy into api_ram so the
     * ARM-side view matches the DSP-side view from boot — without this
     * mirror, every ARM read into the overlay zone returns 0 while the
     * DSP executes the copied code, which silently splits the two views. */
    for (int i = 0; i < 0x2780; i++) {
        uint16_t addr = 0x0080 + i;
        uint16_t val = s->prog[0x7080 + i];
        s->data[addr] = val;
        if (s->api_ram &&
            addr >= C54X_API_BASE && addr < C54X_API_BASE + C54X_API_SIZE)
            s->api_ram[addr - C54X_API_BASE] = val;
    }

    /* prog[0xFF80..0xFF83] is left as the legitimate PROM1 mirror (0x56d0,
     * 0x9631, 0xf820, 0xff89 from the dump). The boot-init redirect is applied
     * at runtime and ONLY while SP still holds the silicon reset value 0x1100
     * - see the c54x_run main loop.
     *
     * A static override of prog[0xFF80] would intercept the silicon reset AND
     * every sequential firmware walk into 0xff80: the ROM has an ordinary
     * subroutine whose RET at 0xff79 pops 0xff7a, and the POPM/STM epilogue
     * walks through 0xff80. Each such walk would become a soft reset, SP would
     * be set to 0x5AC8, the state would derail and the DSP would sit in a
     * boot-reset cycle with FB never stabilising past the first 4 s. */

    /* Boot ROM stubs at 0x0000-0x007F. They prevent a stack runaway when a
     * computed call lands in the stub area, at no cost: reverting them to NOPs
     * gives an identical PC histogram and the same IMR behaviour.
     *
     * Per slot:
     *   - 0x0000/0x0001   : RET (0xFC00), pops ret_pc, BALANCED return
     *   - 0x02..0x7F      : FRET (0xF4E4), return-from-far
     *
     * RET at 0x0000 rather than IDLE or LDMM, because the firmware does near
     * CALAs to 0x0000 with A=0 (the null/default handler path; for instance
     * the LDU at 0xfa7e reads a table pointer of 0, then CALA A=0). A near
     * CALA pushes one word, RET pops one, so the return is balanced and the
     * boot continues.
     *   - IDLE does not return: it halts, slides 0x0000 -> 0x0002 into the
     *     FRET loop, and leaks SP (0x1106 -> 0x4d75).
     *   - LDMM SP,B + RET returns but sets SP = B, so B=0 gives SP=0 and pops
     *     garbage.
     * The rest stays FRET, so far calls (FCALA pushes 2) that land in the zone
     * are balanced by a 2-word pop. The firmware idles at its real point, the
     * IDLE of the TDMA slot table (doc/DSP_ROM_MAP.md). */
    for (int i = 0; i < 0x80; i++)
        s->prog[i] = 0xF4E4;  /* FRET: return-from-far (far call into a stub) */
    s->prog[0x0000] = 0xFC00;  /* RET: pops ret_pc, balances the near CALA to 0 */
    s->prog[0x0001] = 0xFC00;  /* RET: likewise */

    /* Reset vector: IPTR * 0x80 */
    uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
    s->pc = iptr * 0x80;  /* 0xFF80 for default PMST */

    C54_LOG("Reset: PC=0x%04x PMST=0x%04x SP=0x%04x prog[PC]=0x%04x",
            s->pc, s->pmst, s->sp, s->prog[s->pc]);

    /* Build identity dump: the silicon-aligned reset values this binary
     * actually uses. If they change, firmware behaviour changes, so a report
     * can be attributed to a code state by reading qemu.log. */
    C54_LOG("BUILD-IDENT silicon-reset: SP=0x%04x BK=0x%04x IMR=0x%04x "
            "ST0=0x%04x ST1=0x%04x PMST=0x%04x",
            s->sp, s->bk, s->imr, s->st0, s->st1, s->pmst);
    C54_LOG("BUILD-IDENT silicon-AR: AR0=0x%04x AR1=0x%04x AR2=0x%04x AR3=0x%04x "
            "AR4=0x%04x AR5=0x%04x AR6=0x%04x AR7=0x%04x",
            s->ar[0], s->ar[1], s->ar[2], s->ar[3],
            s->ar[4], s->ar[5], s->ar[6], s->ar[7]);
    /* Decoder fix flags: removing these fixes from the source changes or
     * removes this line, which identifies the binary that produced a run. */
    C54_LOG("BUILD-IDENT decoder-fixes: F1xx-FIRS-catch=REMOVED "
            "L3609-src-dst=FIXED F-AUDIT-v5=max-min-cmpl-rnd-roltc-fixed "
            "F2xx-ALU-block=ADDED-2026-05-25-night "
            "F3xx-INTR-mis-REMOVED-ADD-SUB-LD-ADDED "
            "PROBE-HIGHVEC-REGIME=2026-06-23 "
            "SQURA-0x38-FIX=2026-06-23 "
            "2026-05-25");

}

int g_c54x_int3_src = 0;   /* 1=trx 2=bsp 3=shunt: INT3 source, diagnostics only */


void c54x_interrupt_ex(C54xState *s, int vec, int imr_bit)
{
    if (vec < 0 || vec >= 32) return;
    if (imr_bit < 0 || imr_bit >= 16) return;
    s->ifr |= (1 << imr_bit);
    if (imr_bit == 12 && frame_it_level_on()) g_frame_it_level = true;  /* arm the frame LEVEL hold */

    /* Frame interrupt rate probe: each dispatch of the frame interrupt with
     * the insn delta since the previous one. A delta near 130 means
     * over-delivery (one per BSP burst), which drowns the DSP; near 256000 is
     * one per frame, which is correct. The frame interrupt is vec 28, not
     * vec 19 (19 is TINT). */
    if (vec == C54X_IT_TPU_FRAME_VEC) {
        static uint64_t last_i3 = 0;
        static unsigned i3n = 0;
        bool post_fb = s->insn_count > 160000u;   /* ~fn 1206: the FB order has been delivered */
        if (i3n < 40 || (post_fb && i3n < 100)) {
            i3n++;
            uint16_t real_page = s->api_ram ? s->api_ram[0x08E2 - 0x0800]
                                            : s->data[0x08E2];
            fprintf(stderr, "[c54x] INT3-RATE #%u src=%d insn=%u delta=%lld idle=%d "
                    "REAL_page(08D4)=0x%04x daram584=0x%04x task_md(058a)=0x%04x\n",
                    i3n, g_c54x_int3_src, s->insn_count,
                    (long long)((uint64_t)s->insn_count - last_i3), s->idle,
                    real_page, s->data[0x0584], s->data[0x058a]);
        }
        last_i3 = s->insn_count;
    }

    bool unmasked = (s->imr & (1 << imr_bit)) != 0;
    /* @BEQUILLE - FIX_BRINT0_UNMASK  (CALYPSO_FIXES=FIX_BRINT0_UNMASK, default OFF)
     *   masks   : the absence of any native arming of IMR bit 5 (BRINT0 / vec 21).
     *   remove  : as soon as the real arming branch is implemented, OR at once if
     *             the test shows the root cause is upstream (vector 21 installed as
     *             zero).
     *   WARNING : DIAGNOSTIC, to be removed, never to be confirmed. It does not
     *             count as a fix.
     * It answers one question: is BRINT0 the LAST lock or only the NEXT one? If
     * unmasking it artificially gets the DSP into the demodulator
     * (CALYPSO_WATCH_9F00_RD goes from 0 to non-zero), it was the last; otherwise
     * the root cause is upstream, the candidate being vector 21 installed as
     * zero. */
    if (imr_bit == 5 && !unmasked && calypso_fix_enabled("FIX_BRINT0_UNMASK")) {
        static unsigned _bu = 0;
        if (_bu++ < 5)
            fprintf(stderr, "[c54x] FIX_BRINT0_UNMASK: bit 5 ARTIFICIALLY unmasked "
                    "(IMR=0x%04x, IFR=0x%04x, PC=0x%04x) — diagnostic, not a fix\n",
                    s->imr, s->ifr, s->pc);
        unmasked = true;
    }

    /* SYNC-DISPATCH-PROBE (unconditional, capped). c54x_interrupt_ex dispatches
     * SYNCHRONOUSLY here, at the moment the interrupt is raised, when INTM=0,
     * and unlike c54x_irq_level_check's "IRQ-LEVEL take" it has no log of its
     * own. This says whether BRINT0 (vec 21) is in fact served silently by this
     * path on every raise, which would explain "never seen pending by the
     * poller" without any bug: the two mechanisms simply never overlap in the
     * window LEVELCHK-EMPIRICAL observes. */
    if (vec == 21) {
        static unsigned _sd = 0;
        if (_sd < 100) {
            _sd++;
            fprintf(stderr, "[c54x] SYNC-DISPATCH-PROBE #%u vec=21(BRINT0) imr_bit=%d "
                    "INTM=%d unmasked=%d idle=%d ifr_before=0x%04x PC=0x%04x insn=%u -> %s\n",
                    _sd, imr_bit, !!(s->st1 & ST1_INTM), unmasked, s->idle, s->ifr, s->pc,
                    s->insn_count,
                    s->idle ? (unmasked ? "DISPATCH(idle-wake)" : "STAYS-PENDING(idle,masked)") :
                    (!(s->st1 & ST1_INTM) && unmasked && s->delay_slots == 0) ? "DISPATCH(normal)" :
                    !unmasked ? "STAYS-PENDING(masked)" : "STAYS-PENDING(INTM=1-or-delay)");
        }
    }

    /* Per SPRU131: IDLE exits on ANY interrupt (masked or unmasked).
     * - Unmasked: branch to vector, set INTM=1
     * - Masked: just resume after IDLE, IFR bit stays set */
    if (s->idle) {
        s->idle = false;
        if (unmasked) {
            /* Service the interrupt: branch to vector */
            c54x_ifr_clear(s, (uint16_t)(1 << imr_bit), "vector-ex");
            s->sp--;
            data_write(s, s->sp, (uint16_t)(s->pc + 1));
            g_sp_ledger.irq_words_pushed++;
            s->sp--;
            data_write(s, s->sp, s->xpc);          /* XPC is always saved */
            g_sp_ledger.irq_words_pushed++;
            g_sp_ledger.irq_entries++;
            g_sp_ledger.net_words += 2;  /* PC and XPC pushed here, outside the exec ring */
            s->st1 |= ST1_INTM;
            /* Capture the preempted context; the foreground DP is unchanged. */
            g_last_intr_insn = s->insn_count; g_last_intr_vec = vec; { extern uint16_t g_piege_pile_sp; extern int g_piege_pile_on; if (!g_piege_pile_on) { g_piege_pile_sp = (uint16_t)(s->sp + 2); g_piege_pile_on = 1; } }
            g_last_intr_fg_pc = (uint16_t)(s->pc + 1); g_last_intr_fg_dp = dp(s);
            s->xpc = 0;                            /* fetch the vector from page 0 */
            uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
            s->pc = (iptr * 0x80) + vec * 4;
            g_c54x_it_prises++;   /* [2026-09-23] diagnostic ANNEAU-EXEC */
            if (vec == 28) {
                if (g_vec28_trace_en < 0)
                    g_vec28_trace_en = calypso_gate("CALYPSO_TRACE_VEC28_STACK", 0);
                if (g_vec28_trace_en && !g_vec28_tracing) {
                    g_vec28_tracing = true;
                    g_vec28_sp_entry = s->sp;
                    g_vec28_trace_pops = 0;
                    fprintf(stderr, "[c54x] VEC28-STACK-TRACE ARMED (idle-wake) "
                            "SP_entry=0x%04x data[SP]=0x%04x(expect XPC) "
                            "data[SP+1]=0x%04x(expect return PC) PC=0x%04x insn=%u\n",
                            s->sp, data_read(s, s->sp), data_read(s, (uint16_t)(s->sp + 1)),
                            s->pc, s->insn_count);
                }
            }
        }
        /* If masked: just wake, advance PC past IDLE */
        if (!unmasked) {
            s->pc++;  /* resume at instruction after IDLE */
        }
    } else if (!(s->st1 & ST1_INTM) && unmasked && s->delay_slots == 0) {
        /* Normal (non-IDLE) interrupt servicing.
         * The delay_slots == 0 guard is faithful to the C54x: an interrupt is
         * NOT recognised between a delayed branch (RETD/RCD/CALLD/BD) and its
         * two delay slots. Vectoring mid-delay would leave delay_slots armed,
         * so on return (RETE) the delayed_pc commit would happen in the wrong
         * context, over-popping SP, corrupting DP and reaching the self-CALA at
         * 0x70c3. The IFR bit stays set, so the interrupt is served on the next
         * call, at most ~2 instructions later, once delay_slots is back to 0. */
        /* FRAME-IT-PRIO (CALYPSO_FRAME_IT_PRIO): when the frame interrupt
         * (bit 12 / vec 28) is latched AND unmasked but a lower-priority
         * interrupt is about to be served - typically BRINT0, vec 21, which the
         * BSP over-delivers once per burst and which drowns the frame - serve
         * the FRAME first in this INTM=0 window. The requested interrupt's bit
         * stays pending and is served on the next edge. This drains a starved
         * frame interrupt (measured 5908 times pending against 1 taken) into
         * vec 28 -> scheduler 0x7234 -> dispatcher -> FB kernel. */
        if (vec != 28 && frame_it_prio_on() &&
            (s->ifr & (1u << 12)) && (s->imr & (1u << 12))) {
            static unsigned _fp = 0;
            if (_fp++ < 30)
                fprintf(stderr, "[c54x] FRAME-IT-PRIO override vec=%d->28 (frame latched) "
                        "IFR=0x%04x IMR=0x%04x PC=0x%04x insn=%u\n",
                        vec, s->ifr, s->imr, s->pc, s->insn_count);
            vec = 28; imr_bit = 12;
            g_frame_it_level = false;   /* release the LEVEL hold, otherwise bit 12 re-asserts and vec 28 over-fires 7x per frame (139k INTM transitions) */
        }
        c54x_ifr_clear(s, (uint16_t)(1 << imr_bit), "vector-ex");
        s->sp--;
        data_write(s, s->sp, (uint16_t)s->pc);
        g_sp_ledger.irq_words_pushed++;
        s->sp--;
        data_write(s, s->sp, s->xpc);              /* XPC is always saved */
        g_sp_ledger.irq_words_pushed++;
        g_sp_ledger.irq_entries++;
        g_sp_ledger.net_words += 2;  /* PC and XPC pushed here, outside the exec ring */
        s->st1 |= ST1_INTM;
        /* Capture the preempted context; the foreground DP is unchanged. */
        g_last_intr_insn = s->insn_count; g_last_intr_vec = vec; { extern uint16_t g_piege_pile_sp; extern int g_piege_pile_on; if (!g_piege_pile_on) { g_piege_pile_sp = (uint16_t)(s->sp + 2); g_piege_pile_on = 1; } }
        g_last_intr_fg_pc = (uint16_t)s->pc; g_last_intr_fg_dp = dp(s);
        s->xpc = 0;                                /* fetch the vector from page 0 */
        uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
        s->pc = (iptr * 0x80) + vec * 4;
        g_c54x_it_prises++;   /* [2026-09-23] diagnostic ANNEAU-EXEC */
        if (vec == 28) {
            if (g_vec28_trace_en < 0)
                g_vec28_trace_en = calypso_gate("CALYPSO_TRACE_VEC28_STACK", 0);
            if (g_vec28_trace_en && !g_vec28_tracing) {
                g_vec28_tracing = true;
                g_vec28_sp_entry = s->sp;
                g_vec28_trace_pops = 0;
                fprintf(stderr, "[c54x] VEC28-STACK-TRACE ARMED (normal) "
                        "SP_entry=0x%04x data[SP]=0x%04x(expect XPC) "
                        "data[SP+1]=0x%04x(expect return PC) PC=0x%04x insn=%u\n",
                        s->sp, data_read(s, s->sp), data_read(s, (uint16_t)(s->sp + 1)),
                        s->pc, s->insn_count);
            }
        }
        /* Start the cycle trace on the frame interrupt (vec 28). */
        if (vec == C54X_IT_TPU_FRAME_VEC) {
            int3_cycle_start(s, s->pc);
        }
    }

    /* Log interrupts: first 20 + every 100th, so we can count them.
     * PMST/IPTR included so we can correlate which vector base the IRQ
     * lands at — INT3 at IPTR=0x1ff (vec=0xffcc) hits a garbage ROM stub,
     * INT3 at IPTR=0x140 (vec=0xa04c) hits the firmware's real handler. */
    static uint64_t int_log_count;
    int_log_count++;
    if (int_log_count <= 20 || (int_log_count % 100) == 0) {
        uint16_t iptr_now = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
        C54_LOG("IRQ #%llu vec=%d bit=%d: INTM=%d IMR=0x%04x IFR=0x%04x "
                "idle=%d PC=0x%04x PMST=0x%04x IPTR=0x%03x",
                (unsigned long long)int_log_count,
                vec, imr_bit, !!(s->st1 & ST1_INTM), s->imr, s->ifr,
                s->idle, s->pc, s->pmst, iptr_now);
    }
}

void c54x_wake(C54xState *s)
{
    s->idle = false;
}

/* Declared at FILE scope, to avoid -Wnested-externs. */
extern void calypso_twl3025_apply_phase(int16_t *iq_samples, int n_samples,
                                        uint32_t fn, uint8_t tn);
/* c54x_task_md(): declared in calypso_c54x.h, defined earlier in this file. */

void c54x_bsp_load(C54xState *s, const uint16_t *samples, int n)
{
    if (n > 2048) n = 2048;

    /* FEED-FP, leg 2 of 2 - OUTPUT. Leg 1 of 2 is in calypso_bsp.c
     * (bsp_trxd_readable): same gate CALYPSO_BSP_FINGERPRINT, same FNV-1a
     * hash, same cap. Here we fingerprint what leaves towards the RIF.
     *
     * Reading it: `identiques` close to the total = FROZEN burst. If the IN
     * leg varies and this one does not, the freeze is between the two. If
     * BOTH are frozen, look upstream of the UDP link (calypso-ipc-device).
     *
     * Caveat: this probe counts CONSECUTIVE repetitions, not distinct ones -
     * an A,B,A,B alternation would report identiques=0 while still being
     * pathological. Acceptable because the observed symptom is a CONSTANT,
     * but no conclusion beyond that case. */
    {
        static int fp_on = -1;
        if (fp_on < 0) fp_on = calypso_gate("CALYPSO_BSP_FINGERPRINT", 0);
        if (fp_on && n > 0) {
            uint32_t h = 2166136261u;
            unsigned nz = 0;
            for (int i = 0; i < n; i++) {
                h = (h ^ (samples[i] & 0xFF)) * 16777619u;
                h = (h ^ (samples[i] >> 8))   * 16777619u;
                if (samples[i]) nz++;
            }
            static uint32_t prev_h;
            static unsigned long long n_tot, n_same;
            n_tot++;
            if (n_tot > 1 && h == prev_h) n_same++;
            prev_h = h;
            if (n_tot <= 20 || (n_tot % 500) == 0)
                fprintf(stderr, "[c54x] FEED-FP OUT #%llu fp=%08x nz=%u/%d "
                        "identical=%llu/%llu\n",
                        n_tot, h, nz, n, n_same, n_tot);
        }
    }

    memcpy(s->bsp_buf, samples, n * sizeof(uint16_t));
    s->bsp_len = n;
    s->bsp_pos = 0;

    /* RATE NORMALISATION - a SINGLE decimation point. The native feeds arrive
     * at INCONSISTENT rates: g_shunt.last_iq (shunt route, the SAME feed as
     * shunt_legit) is RAW @4SPS (1083333 Hz = 4x270833, undecimated, cf.
     * osmo-trx rx-sps=4), whereas the BSP deliver_buffered path already
     * decimates /4 to 1SPS. Depending on the active path c54x_bsp_load was
     * therefore handed 4SPS OR 1SPS, so the correlator and apply_phase (both
     * of which expect 1SPS, FCCH = +pi/2 per sample) mangled the 4SPS bursts
     * -> inconsistent dphi (tone folded onto DC). Decimation by DECIM happens
     * HERE, but ONLY if the input is oversampled (n indicates 4SPS: 148 sym
     * x4x2 = 1184 words, versus 296 @1SPS) -> never a double decimation,
     * output ALWAYS 1SPS, every path uniform (like shunt_legit).
     * DECIM = CALYPSO_BSP_IQ_DECIM (default 4). */
    {
        static int decim = -1;
        if (decim < 0) {
            const char *d = calypso_getenv("CALYPSO_BSP_IQ_DECIM");
            decim = (d && *d) ? atoi(d) : 4;
            if (decim < 1) decim = 1;
        }
        if (decim > 1 && n > 2 * 296) {          /* 4SPS detected (n ~1184) */
            int oc = 0;
            for (int k = 0; (k * decim) * 2 + 1 < n; k++) {
                s->bsp_buf[2 * oc]     = s->bsp_buf[2 * (k * decim)];
                s->bsp_buf[2 * oc + 1] = s->bsp_buf[2 * (k * decim) + 1];
                oc++;
            }
            n = oc * 2;                          /* n becomes the 1SPS count */
            s->bsp_len = n;
        }
    }

    /* AFC AT THE CONVERGENCE POINT. The VCXO rotation (apply_phase) used to be
     * applied only in calypso_bsp_deliver_buffered (calypso_bsp.c:1888), which
     * is NOT the live native path (measured: b-bsp-load-ok=0, the feed goes
     * elsewhere). The native DSP therefore received UNROTATED samples -> OPEN
     * AFC loop -> the firmware integrates the error with no effect on the
     * samples -> DAC runaway (-700 -> 4095, +34 kHz) -> FCCH rotation outside
     * the DSP capture range (+-20 kHz) -> nonsensical TOA. Here ALL feeds
     * converge (c54x_bsp_load -> RIF), so the rotation is applied ONCE, on
     * bsp_buf (mutable), and bsp_buf is what is fed to the RIF. See
     * CHAINE_RF_MATERIELLE.md:106: "apply_phase just before c54x_bsp_load".
     * tn=0 (FB/SB = TS0; a constant phase offset does not change the corrected
     * FREQUENCY). Inert when CALYPSO_TWL3025_AFC=0 (apply_phase returns
     * early). */
    calypso_twl3025_apply_phase((int16_t *)s->bsp_buf, n / 2,
                                calypso_trx_get_fn(), 0);
    /* NOISE INJECTOR (AWGN) on ALL downlink bursts, at the point where the feeds converge
     * (BSP synthesis, passthrough, replay). Synthetic bursts are perfect: the ROM scales its soft
     * values by a noise estimate (SB: PROM0 0x7e40 `squrs @0x22,a` = E - c^2; NB: 0x8168 ->
     * 0x82d0) and a zero noise breaks it.
     *   CALYPSO_BSP_BRUIT=<sigma>   standard deviation per I and Q component, in int16 sample units
     *   CALYPSO_BSP_SNR_DB=<dB>     or sigma computed per burst: P_signal / (2 sigma^2) = 10^(dB/10)
     * Deterministic draw (seed = fn, rank of the burst in the frame, CALYPSO_BSP_BRUIT_GRAINE): the
     * replay stays reproducible. Default: no noise. */
    {
        static double sigma_fixe = -2, snr_db = -999;
        static uint32_t graine0;
        if (sigma_fixe == -2) {
            const char *e = getenv("CALYPSO_BSP_BRUIT"), *r = getenv("CALYPSO_BSP_SNR_DB"), *g = getenv("CALYPSO_BSP_BRUIT_GRAINE");
            sigma_fixe = (e && *e) ? atof(e) : 0.0;
            if (r && *r) snr_db = atof(r);
            graine0 = (g && *g) ? (uint32_t)strtoul(g, NULL, 0) : 0x9e3779b9u;
            if (sigma_fixe > 0 || snr_db > -999)
                fprintf(stderr, "[c54x] NOISE INJECTOR: %s %g\n", sigma_fixe > 0 ? "sigma" : "SNR dB",
                        sigma_fixe > 0 ? sigma_fixe : snr_db);
        }
        if ((sigma_fixe > 0 || snr_db > -999) && n >= 2) {
            static uint32_t fn_prec = 0xffffffffu, rang;
            uint32_t fn = calypso_trx_get_fn();
            rang = (fn == fn_prec) ? rang + 1 : 0;
            fn_prec = fn;
            double sigma = sigma_fixe;
            if (sigma <= 0) {
                double p = 0;
                for (int k = 0; k < n; k++) { double v = (int16_t)s->bsp_buf[k]; p += v * v; }
                p /= (n / 2);                                  /* puissance complexe moyenne */
                sigma = sqrt(p / (2.0 * pow(10.0, snr_db / 10.0)));
            }
            uint32_t x = graine0 ^ (fn * 2654435761u) ^ (rang * 40503u + 1u);
            if (!x) x = 1;
            for (int k = 0; k + 1 < n; k += 2) {
                double u1, u2;
                x ^= x << 13; x ^= x >> 17; x ^= x << 5; u1 = ((x >> 8) + 1.0) / 16777217.0;
                x ^= x << 13; x ^= x >> 17; x ^= x << 5; u2 = (x >> 8) / 16777216.0;
                double r = sigma * sqrt(-2.0 * log(u1));
                double vi = (int16_t)s->bsp_buf[k]     + r * cos(2 * M_PI * u2);
                double vq = (int16_t)s->bsp_buf[k + 1] + r * sin(2 * M_PI * u2);
                if (vi > 32767) vi = 32767;
                if (vi < -32768) vi = -32768;
                if (vq > 32767) vq = 32767;
                if (vq < -32768) vq = -32768;
                s->bsp_buf[k] = (uint16_t)(int16_t)lrint(vi);
                s->bsp_buf[k + 1] = (uint16_t)(int16_t)lrint(vq);
            }
        }
    }

    /* The same burst feeds the RIF receive FIFO, which is the route the DSP
     * firmware actually reads it through (PORTR DRR after seeing SPCR).
     * bsp_buf stays in place for the probes and for the older PORTR PA=0xF430
     * path (CALYPSO_FIX_PORTR). What is fed is bsp_buf (= the samples rotated
     * by the AFC above), not `samples` (const, unrotated). */
    /* FN GATING - push to the RIF/correlator ONLY the bursts of an FCCH frame
     * during FB acquisition. Root cause: this feed had NO FN gate at all
     * (DIRECT_FEED bypasses the match), so the correlator buffer at 0x0cce
     * received EVERY burst (mostly non-FCCH), mixed and overwritten ->
     * VARIABLE magnitude (~100..28000, versus a constant one for FCCH) ->
     * flat correlation surface -> argmax at the window edge r39 -> TOA=39
     * (never 23). Feeding only the FCCH frames {1,11,21,31,41} (emulated
     * offset, cf. calypso_dsp_shunt.c:3710) leaves the correlator seeing only
     * the real tone. Gate CALYPSO_RIF_FCCH_ONLY (default OFF, reversible).
     * The gating applies ONLY in FB mode (d_task_md 5/8) so the other tasks
     * (SB/NB) are not starved of their burst. */
    {
        static int rif_fcch = -1;
        if (rif_fcch < 0) rif_fcch = calypso_gate("CALYPSO_RIF_FCCH_ONLY", 0);
        int _push = 1;
        if (rif_fcch) {
            /* Filter in FB (task_md 5/8) AND in IDLE (0): the RIF stage keeps
             * only the LAST burst pushed, so letting the non-FCCH idle bursts
             * through (87% of the time) makes the FB DMA drain a polluted
             * burst. NOT filtered in SB (6) / NB: those tasks need THEIR own
             * frame. */
            uint16_t _md = c54x_task_md(s);   /* FB=5, TCH_FB=8, SB=6 */
            if (_md == 5 || _md == 8 || _md == 0) {
                int _p = (int)(calypso_trx_get_fn() % 51u);
                /* Natively the mission does not switch to 6 on the SCH frame
                 * (the get_task_md fallback stays 5/0), so an FCCH-only filter
                 * also smothered the SCH -> 0x0e4e (the SB DMA destination)
                 * drained on a stale FCCH/idle burst -> garbage sb_toa. GSM
                 * 05.02: on the BCCH during acquisition, only FCCH (tone) and
                 * SCH (sync) carry meaning on TS0. So push FCCH AND SCH
                 * (= FCCH+1). The DMA routes by AAD (FCCH -> 0x0cce, SCH ->
                 * 0x0e4e) on DIFFERENT frames, so 0x0cce stays clean (FCCH
                 * only) and 0x0e4e finally receives a real SCH. */
                int _is_fcch = ((_p % 10) == 1) && (_p <= 41); /* FCCH in {1,11,21,31,41} */
                int _is_sch  = ((_p % 10) == 2) && (_p <= 42); /* SCH  in {2,12,22,32,42} */
                _push = _is_fcch || _is_sch;
            }
        }
        if (_push)
            calypso_rif_rx_burst(s, s->bsp_buf, n);
    }

    /* Confirm what the PORTR PA=0x0034 serving path will hand the DSP,
     * and also flag if the DSP consumed less than half of the previous
     * batch before a new one arrived (would indicate correlator starvation
     * or DSP never reading via PORTR at all). */
    static uint64_t load_count;
    load_count++;
    if (load_count <= 10 || (load_count % 1000) == 0) {
        C54_LOG("BSP LOAD #%llu n=%d: %04x %04x %04x %04x %04x %04x %04x %04x",
                (unsigned long long)load_count, n,
                n > 0 ? samples[0] : 0, n > 1 ? samples[1] : 0,
                n > 2 ? samples[2] : 0, n > 3 ? samples[3] : 0,
                n > 4 ? samples[4] : 0, n > 5 ? samples[5] : 0,
                n > 6 ? samples[6] : 0, n > 7 ? samples[7] : 0);
    }
}

