/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * c54x_internal.h - internal header of the C54x core.
 *
 * The core is split by role:
 *   calypso_c54x.c  init / reset / c54x_run loop / public API
 *   c54x_exec.c     c54x_exec_one and the instruction families
 *   c54x_decode.c   operand resolution (Smem/Lmem/Xmem), conditions
 *   c54x_mem.c      data and program memory, overlay, locks
 *   c54x_irq.c      IFR/IMR, frame interrupt, interrupt dispatch
 *   c54x_probes.c   probes and traces (diagnostics only)
 *
 * This header carries what those files share: includes, constants, types and
 * core global state. It is STRICTLY internal.
 *
 * File-scope anonymous structs were given names (c54x_<var>_s): two anonymous
 * definitions are DIFFERENT types from one translation unit to the next, which
 * makes them impossible to share.
 */
#ifndef CALYPSO_C54X_INTERNAL_H
#define CALYPSO_C54X_INTERNAL_H


#include "calypso_c54x.h"
extern int c54x_rapide;   /* fast path, see calypso_c54x.h */
/* Switch for the PURE probes (those that only read the state and log or
 * count). Hundreds of PC tests, static counters and diagnostic prog_fetch
 * calls per instruction cost too much for real time (13+ M insn/s needed),
 * so they sit behind this switch. Resolved ONCE (c54x_sondes_resoudre, called
 * by c54x_init and at the top of c54x_run): CALYPSO_SONDES=1, or CALYPSO_DEBUG
 * non-empty, or -vvvv and above in c54x_exe (main.c sets it before c54x_init).
 * Default: off.
 *   -1 = not resolved yet (treated as off by C54X_SONDES)
 * Whatever MODIFIES the state (@BEQUILLE, realignments, forcings, OVM, timer,
 * IRQ) and whatever feeds other processes (/dev/shm, side-bands) stays OUTSIDE
 * this switch, executed as is and in the same order. With CALYPSO_SONDES=1 the
 * output is identical to the unswitched one. */
/* Counter of TAKEN (vectored) interrupts, all paths: replay at the top of
 * c54x_run, c54x_irq_level_check, c54x_interrupt_ex. Pure diagnostic counter,
 * always maintained (one increment per taken interrupt); it tells the
 * ANNEAU-EXEC ring whether an interrupt was taken in the current instruction. */
#include "calypso_rif.h"
#include "calypso_rhea_dma.h"
#include "hw/arm/calypso/calypso_xio.h"   /* SAM/HOM arbitration */
#include "calypso_mailbox.h"
#include "hw/arm/calypso/calypso_invariants.h"
#include "calypso_bsp.h"
#include "hw/arm/calypso/calypso_trf6151.h"
#include "calypso_full_pcb.h"  /* daram_lock, api_ram_lock */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>   /* DARAM-SANITY: coherence/dphi of the corr buffer */
/* DARAM-FNSTAMP counters, defined in calypso_bsp.c. */
extern unsigned calypso_daram_last_fn;


static int g_boot_trace = 0;
/* VEC28-STACK-TRACE, gated by CALYPSO_TRACE_VEC28_STACK. READ-ONLY diagnostic:
 * traces the software stack from a vec28 interrupt entry (2-word PC+XPC push by
 * c54x_interrupt_ex) through every RET-family instruction until SP returns to
 * its pre-interrupt level, to show whether a 1-word RET/RCD/RETED pop consumes
 * the orphaned XPC word (expected 0x0000) as if it were a return PC. Observes
 * only; no DSP state is modified. */
static bool g_vec28_tracing = false;
static uint16_t g_vec28_sp_entry = 0;
static unsigned g_vec28_trace_pops = 0;

#include "hw/arm/calypso/calypso_debug.h"


/* ================================================================
 * Helpers
 * ================================================================ */

/* Sign-extend 40-bit accumulator */
static inline int64_t sext40(int64_t v)
{
    if (v & ((int64_t)1 << 39))
        v |= ~(((int64_t)1 << 40) - 1);
    else
        v &= ((int64_t)1 << 40) - 1;
    return v;
}

/* Saturate 40-bit to 32-bit (OVM mode) */
static inline int64_t sat32(int64_t v)
{
    if (v > 0x7FFFFFFF) return 0x7FFFFFFF;
    if (v < (int64_t)(int32_t)0x80000000) return (int64_t)(int32_t)0x80000000;
    return v;
}

/* Get ARP from ST0 */
static inline int arp(C54xState *s)
{
    return (s->st0 >> ST0_ARP_SHIFT) & 7;
}

/* Get DP from ST0 */
static inline uint16_t dp(C54xState *s)
{
    return s->st0 & ST0_DP_MASK;
}

/* Get ASM from ST1 (5-bit signed) */
static inline int asm_shift(C54xState *s)
{
    int v = s->st1 & ST1_ASM_MASK;
    if (v & 0x10) v |= ~0x1F;  /* sign extend */
    return v;
}

typedef struct {
    uint64_t per_pc[0x10000];
    uint64_t total;
    uint64_t last_log_insn;
    uint64_t last_summary_insn;
    uint16_t last_exec_pc;
} WatchWriteState;
#define AR_HIST_MAX 64
typedef struct {
    uint16_t pc;
    uint16_t op_last;
    uint16_t val_last;
    uint32_t count;
} ArEntry;
struct sp_evt { uint16_t pc; uint16_t op; int16_t delta; uint16_t sp; };
#define STKSLOT_LO 0x1100
#define STKSLOT_HI 0x1140
#define STKSLOT_N  (STKSLOT_HI - STKSLOT_LO + 1)
enum { RR_MMRS, RR_LOW, RR_APIRAM, RR_TARGET, RR_WRAP, RR_OTHER, RR_NUM };
#define WMAP_PCS 64

/* ---- named structures for the core global state ---- */
struct c54x_g_wmap_s { uint16_t pc; uint32_t n; uint16_t v[8]; uint8_t nv;
                uint16_t mn, mx; uint16_t addr0; uint32_t n0; };
struct c54x_g_sp_ledger_s {
    uint64_t sp_pushes;        /* SP delta < 0 events */
    uint64_t sp_pops;          /* SP delta > 0 events */
    int64_t  net_words;        /* total words pushed - total words popped */
    uint64_t irq_entries;      /* count of c54x_interrupt_ex actual dispatches */
    uint64_t irq_words_pushed; /* words written by IRQ entry path (1 or 2 per APTS) */
    uint64_t last_dump_insn;
};

/* ---- core global state, defined in one of the .c files ---- */
extern ArEntry  g_ar_hist[8][AR_HIST_MAX];
extern int      g_last_intr_vec;
extern uint16_t g_prev_op;
extern uint16_t g_prev2_op;
extern int g_tc_fiable;      /* TC set by CMPM/BITF and untouched since (c54x_exec.c) */
extern struct sp_evt g_spring[64];
extern uint16_t g_stkslot_wpc[STKSLOT_N];
extern uint16_t g_stkslot_wop[STKSLOT_N];
extern uint8_t  g_stkslot_written[STKSLOT_N];
extern uint16_t g_rmap_pclo, g_rmap_pchi;
extern struct c54x_g_wmap_s g_wmap[WMAP_PCS];
extern int      g_wmap_n;
extern uint16_t g_wmap_lo, g_wmap_hi, g_wmap_lo2, g_wmap_hi2;
extern uint16_t g_dio_pclo, g_dio_pchi;
extern struct c54x_g_sp_ledger_s g_sp_ledger;
extern bool g_c54x_early_booted;

/* ---- functions shared between the core files ---- */
uint16_t prog_fetch(C54xState *s, uint16_t pc);
uint16_t prog_read(C54xState *s, uint32_t addr);

/* Floor of the OVLY alias: 0x0000-0x005F are the memory-mapped registers, 0x0060-0x007F the
 * DARAM scratch pad, which the SCH filter bank reads back through program space (FIRS
 * pmad=0x0061..0x0064). */
#define C54X_OVLY_BAS 0x0060
/* 0xE000-0xFFFF is banked in pages 1 and 2 (32K PROM1/PROM2). */
static inline int c54x_xpc_haut_banque(uint16_t xpc)
{
    return (xpc & 0x7f) == 1 || (xpc & 0x7f) == 2;
}
/* Program fetch of the core; c54x_mem.c keeps an out-of-line prog_fetch for pont.c. */
static inline uint16_t c54x_prog_fetch_vite(C54xState *s, uint16_t pc)
{
    if ((s->pmst & PMST_OVLY) && pc >= C54X_OVLY_BAS && pc < 0x2800)
        return s->data[pc];
    if (pc >= 0x8000 && (pc < 0xE000 || c54x_xpc_haut_banque(s->xpc)))
        return s->prog[(((uint32_t)s->xpc << 16) | pc) & (C54X_PROG_SIZE - 1)];
    return s->prog[pc];
}
#define prog_fetch(s, pc) c54x_prog_fetch_vite((s), (pc))

void a_track_init_lazy(void);
void a_track_iter(C54xState *s, uint16_t prev_pc, uint16_t prev_op);
void ar6_at_init_lazy(void);
void ar6_at_iter(C54xState *s, uint16_t prev_pc, uint16_t prev_op);
void awrite_log_push(uint16_t pc, uint8_t xpc, uint16_t op, int64_t old_a, int64_t new_a, uint64_t insn);
void c54x_fire_tint(C54xState *s);
void c54x_ifr_clear(C54xState *s, uint16_t mask, const char *site);
bool calypso_fix_enabled(const char *name);
const char *classify_xfer_op(uint16_t op);
void corr_entry_track(uint16_t pc, void *s_void);
void corr_read_dump(const char *trig);
void corr_trace_init_lazy(void);
uint16_t data_read(C54xState *s, uint16_t addr);
void data_write(C54xState *s, uint16_t addr, uint16_t val);

/* PLAIN DATA RAM, INLINE. Every DSP instruction reads or writes data memory; most of those accesses
 * land in plain DARAM/SARAM, where data_read/data_write (c54x_mem.c) end in s->data[addr] after a
 * row of special cases. Those cases all sit in: the memory-mapped registers and the scratch pad
 * (< 0x0060), the API RAM (0x0800..0x27FF), the correlator buffer probe (0x2BC0..0x2BFF) and the
 * write-dropped words 0x9000..0xDFFF with (addr & 0x7F) == 7. Outside them the inline path below
 * does exactly what the full path does (mailbox hook included). c54x_mem.c itself keeps the full
 * functions (C54X_MEM_C). */
#ifndef C54X_MEM_C
#include "calypso_mailbox.h"
static inline bool c54x_ram_simple(uint16_t addr)
{
    return addr >= 0x0060 && (addr < 0x0800 || (addr >= 0x2800 && (addr < 0x2BC0 || addr > 0x2BFF)));
}
static inline uint16_t c54x_data_read_vite(C54xState *s, uint16_t addr)
{
    if (c54x_ram_simple(addr)) {
        calypso_mbx(MBX_DSP_RD, addr, s->data[addr], 0, s->pc, 0, s->insn_count);
        return s->data[addr];
    }
    return data_read(s, addr);
}
static inline void c54x_data_write_vite(C54xState *s, uint16_t addr, uint16_t val)
{
    if (c54x_ram_simple(addr) && !(addr >= 0x9000 && addr <= 0xDFFF && (addr & 0x7F) == 0x07)) {
        calypso_mbx(MBX_DSP_WR, addr, val, s->data[addr], s->pc, 0, s->insn_count);
        s->data[addr] = val;
        return;
    }
    data_write(s, addr, val);
}
#define data_read(s, a)     c54x_data_read_vite((s), (a))
#define data_write(s, a, v) c54x_data_write_vite((s), (a), (v))
#endif
void fbdb_probe_check_pc(uint16_t pc, void *s_void);
void force_intm_oneshot_check(C54xState *s);
void int3_cycle_end_good(C54xState *s, uint16_t return_addr);
void int3_cycle_start(C54xState *s, uint16_t target_pc);
void int3_cycle_track_branch(C54xState *s, uint16_t exec_pc, uint16_t exec_op, int consumed);
void mvpd_trace_dump_if_due(unsigned insn);
void mvpd_trace_init_lazy(void);
void nop_guard_dump(C54xState *s, uint16_t pc, uint8_t xpc);
int pc_in_nop_region(const C54xState *s, uint16_t pc, uint8_t xpc);
void stuck_probe_check(C54xState *s);
void xfer_log_push(uint16_t src_pc, uint8_t src_xpc, uint16_t op, uint16_t tgt_pc, uint8_t tgt_xpc, int64_t a_val, uint64_t insn);

void ar_write_track(C54xState *s, unsigned idx, uint16_t new_val);
uint16_t c54x_circ_ref(uint16_t ar, int step, uint16_t bk);
bool c54x_cond_true(C54xState *s, uint8_t cc);
bool c54x_irq_level_check(C54xState *s);
void c54x_par_postmod(C54xState *s, int ar, int mod);
uint32_t c54x_prog_xlate(const C54xState *s, uint16_t addr16);
void corr_read_record(uint16_t addr);
void fbdb_probe_read_3dc0(uint16_t addr, uint16_t val, uint16_t pc, unsigned insn);
void fbdb_probe_write_3dc0(uint16_t addr, uint16_t old_val, uint16_t new_val, uint16_t pc, unsigned insn);
void mvpd_trace_record(uint16_t addr);
void read_stats_record(uint16_t addr);
void read_stats_trigger_check(C54xState *s);
uint16_t resolve_lmem(C54xState *s, uint16_t opcode);
uint16_t resolve_mmr(C54xState *s, uint16_t opcode);
uint16_t resolve_smem(C54xState *s, uint16_t opcode, bool *indirect);
uint16_t resolve_xmem(C54xState *s, uint16_t op);
void rsbx_intm_check(C54xState *s, uint16_t op);
void scratchwr_note(C54xState *s, uint16_t a, uint16_t v, const char *espace);
void sp_abs_track(C54xState *s, uint16_t new_val, uint8_t site);
void st0_ring_rec(C54xState *s, uint16_t val, char kind);
void throughput_tick(uint64_t insn_count);
bool watch_write_zone_check(C54xState *s, uint16_t addr, uint16_t val, const char *name, uint16_t lo, uint16_t hi, WatchWriteState *st);

void prog_write(C54xState *s, uint32_t addr, uint16_t val);

uint16_t c54x_revcarry(C54xState *s, uint16_t ar, uint16_t ar0, int sub);

#endif /* CALYPSO_C54X_INTERNAL_H */
