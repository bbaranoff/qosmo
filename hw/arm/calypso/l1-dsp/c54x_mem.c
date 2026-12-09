/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * c54x_mem.c - data and program memory: data_read/write, prog_fetch, overlay.
 *
 * Split out of calypso_c54x.c on 2026-09-18; file map in c54x_internal.h.
 */
#include "c54x_internal.h"
#include "hw/arm/calypso/calypso_debug.h"
#include "calypso_bsp.h"

static uint16_t data_read_locked(C54xState *s, uint16_t addr);
/* DEMODIO: forward declaration - the helper is defined further down, but its
 * caller data_read comes first. */
static void dio_note(C54xState *s, const char *rw, uint16_t addr, uint16_t val);

/* FBWATCH: FB-dispatch probe behind its own env (CALYPSO_FBWATCH=1), resolved
 * once into a static int so the hot path costs one int test. Deliberately NOT
 * routed through calypso_debug_enabled: the master gate must stay 0 to keep the
 * 127 debug gates short-circuited and QEMU real-time. Declared here because
 * data_read_locked uses it. Watches page reads, d_fb_det and the canary. */
int      g_fbwatch_on = -1;

uint16_t data_read(C54xState *s, uint16_t addr)
{
    /* Mailbox monitor: logs the value as found in memory on entry. The few cells
     * synthesized further down (FB-STREAM) show up on the write side anyway.
     * Placed BEFORE the fast path: c54x_exe runs with c54x_rapide and
     * CALYPSO_MAILBOX=1 must still produce its file. Monitor off, the cost is
     * one int load (calypso_mbx_actif) per access. */
    calypso_mbx(MBX_DSP_RD, addr, s->data[addr], 0, s->pc, 0, s->insn_count);
    return data_read_locked(s, addr);

    /* FEED-DST - which buffer does the demod actually read? Gate
     * CALYPSO_FEED_DST (default 0), read-only, capped.
     *
     * [2026-08-04] The DMA delivers real IQ (295/296 non-zero words in steady
     * state) yet the DSP still publishes 89 % zeros in a_cd, so check whether the
     * demod reads where the DMA writes before blaming the opcode decoder.
     *
     *   zone A = 0x0cce..0x0df5: DMA destination (AAD=0x99c -> api_ram[0x4ce],
     *            DSP word 0x0800+0x4ce), where the real IQ lands.
     *   zone B = 0x4c00..0x4d27: correlator buffer (CALYPSO_BSP_DARAM_ADDR).
     *
     * A>0 and B=0 -> the demod reads the DMA, the fault is downstream
     * (decoder/ALU). A=0 and B>0 -> it reads a buffer the DMA never feeds, which
     * explains the zeros with no ALU bug. Both 0 -> neither, and the question
     * changes.
     *
     * Counts READS, not frames: an A/B ratio says how many words were read
     * where, not which buffer the demod prefers. The listed PCs are the first 8
     * distinct ones seen, not the most frequent. */
    {
        static int fd_on = -1;
        if (fd_on < 0) {
            fd_on = calypso_gate("CALYPSO_FEED_DST", 0);
            /* Arming trace: without it a silent probe is indistinguishable
             * from a disabled one. ARMEE with no A/B line after it means the
             * demod reads neither 0x0cce nor 0x4c00 - a result, not a failure. */
            fprintf(stderr, "[c54x] FEED-DST %s (CALYPSO_FEED_DST=%d) — "
                    "A=0x0cce..0x0df5 (DMA dest), B=0x4c00..0x4d27 (correlator)\n",
                    fd_on ? "ARMED" : "off", fd_on);
        }
        if (fd_on) {
            int zone = (addr >= 0x0cce && addr <= 0x0df5) ? 0
                     : (addr >= 0x4c00 && addr <= 0x4d27) ? 1 : -1;
            if (zone >= 0) {
                static unsigned long long n_rd[2];
                static uint16_t pcs[2][8];
                static unsigned  pcn[2][8];
                static int       npc[2];
                n_rd[zone]++;
                int k;
                for (k = 0; k < npc[zone]; k++)
                    if (pcs[zone][k] == s->pc) { pcn[zone][k]++; break; }
                if (k == npc[zone] && npc[zone] < 8) {
                    pcs[zone][k] = s->pc; pcn[zone][k] = 1; npc[zone]++;
                }
                unsigned long long tot = n_rd[0] + n_rd[1];
                static unsigned n_print;
                if ((tot == 1 || (tot % 20000) == 0) && n_print < 20) {
                    n_print++;
                    fprintf(stderr, "[c54x] FEED-DST A(DMA 0x0cce)=%llu "
                            "B(corr 0x4c00)=%llu\n", n_rd[0], n_rd[1]);
                    for (int z = 0; z < 2; z++) {
                        fprintf(stderr, "[c54x] FEED-DST   %s PC:",
                                z == 0 ? "A" : "B");
                        for (int j = 0; j < npc[z]; j++)
                            fprintf(stderr, " 0x%04x(%u)", pcs[z][j], pcn[z][j]);
                        fprintf(stderr, "%s\n", npc[z] ? "" : " (no read)");
                    }
                    fflush(stderr);
                }
            }
        }
    }

    /* FB-STREAM (gates CALYPSO_FB_STREAM, CALYPSO_FB_STREAM_CELL / _CELLQ):
     * injects a fresh FCCH sample on every read of the demod sample cell, which
     * gives 0x2a00 a real window independent of cadence; models the on-chip DMA.
     * The I/Q cells are configurable because WATCH-9F00-RD measured the demod
     * reading 0x9260/0x9261, not the 0x9213/0x9215 default. */
    static uint16_t _fscI = 0, _fscQ = 0;
    if (_fscI == 0) {
        const char *c = calypso_getenv("CALYPSO_FB_STREAM_CELL");  _fscI = c ? (uint16_t)strtol(c, NULL, 0) : 0x9213;
        const char *q = calypso_getenv("CALYPSO_FB_STREAM_CELLQ"); _fscQ = q ? (uint16_t)strtol(q, NULL, 0) : 0x9215;
    }
    if (s->pc >= 0x9f00 && s->pc <= 0x9fb8 && (addr == _fscI || addr == _fscQ)) {
        static int _fs = -1;
        /* @BEQUILLE - FB_STREAM (read side)  (CALYPSO_FB_STREAM, default OFF)
         *   masque  : the missing on-chip DMA. Injects a fresh sample on every
         *             read of the cell instead of a peripheral filling the
         *             buffer.
         *   retirer : once the buffer is fed by the real path (BSP -> DARAM).
         *   Note: inert with CORR_ENTRY=0x94f5 - cells 0x9260/61 are never read
         *   there (measured 2026-07-28 by WATCH-9F00-RD). */
        if (_fs < 0) _fs = calypso_gate("CALYPSO_FB_STREAM", 0);
        if (_fs) {
            static uint16_t _si, _sq; static int _hv = 0; uint16_t _rv;
            if (addr == _fscI) { _hv = calypso_bsp_fb_stream_next(&_si, &_sq) ? 1 : 0; _rv = _hv ? _si : s->data[addr]; }
            else { _rv = _hv ? _sq : s->data[addr]; }
            static unsigned _sl = 0;
            if (_sl++ < 24)
                fprintf(stderr, "[c54x] FB-STREAM addr=0x%04x -> 0x%04x (cell 0x%04x) hv=%d PC=0x%04x\n",
                        addr, _rv, s->data[addr], _hv, s->pc);
            return _rv;
        }
    }
    if (s->pc >= 0x9f00 && s->pc <= 0x9fb8) {
        static int _r9 = -1;
        if (_r9 < 0) _r9 = calypso_gate("CALYPSO_WATCH_9F00_RD", 0);
        if (_r9) {
            /* WATCH-9F00-RD (gate CALYPSO_WATCH_9F00_RD): the demod stage at
             * 0x9f00..0x9fb8 writes its result into the 0x2a00 workzone, so its
             * input is whatever it reads. Logs every read on that path, with no
             * exclusion, to locate the real source I/Q buffer. */
            static unsigned _n9 = 0;
            if (_n9++ < 200)
                fprintf(stderr, "[c54x] WATCH-9F00-RD PC=0x%04x reads addr=0x%04x val=0x%04x insn=%u\n",
                        s->pc, addr, s->data[addr], s->insn_count);
        }
    }
    /* Correlator read tracer (env-gated CALYPSO_CORRELATOR_TRACE=1): records
     * addr only while PC is in [CORR_PC_LO..CORR_PC_HI), the FB-det range.
     * Cost when OFF: one compare plus one branch. */
    if (g_corr_trace_enabled > 0 && s->pc >= CORR_PC_LO && s->pc < CORR_PC_HI) {
        corr_read_record(addr);
    }
    /* IQ-READ tracer: who reads the BSP DMA buffer [0x2a00..0x2b27]? Confirms
     * that the FB correlator consumes the real I/Q the BSP wrote, and at which
     * PC (the actual correlator site). Cap 60, ~zero cost outside the zone. */
    if (addr >= 0x2a00 && addr < 0x2b28 && s->data[addr] != 0) {
        static unsigned iqr = 0, iqseen = 0;
        iqseen++;
        /* Boot (first 60) plus 1-in-8000 past insn>50M, so the sample covers
         * what the correlator reads at FB-det time (insn ~71M) and not just the
         * stale boot buffer. */
        if (iqr < 60 || (s->insn_count > 50000000u && (iqseen % 8000) == 0)) {
            uint16_t val = s->data[addr];
            /* A/B (complex correlation accumulators, 40-bit sign-extended)
             * plus the values under the other pointers during the I/Q read. */
            int64_t a = (s->a & 0x8000000000LL) ? (int64_t)(s->a | ~0xFFFFFFFFFFLL) : (int64_t)s->a;
            int64_t b = (s->b & 0x8000000000LL) ? (int64_t)(s->b | ~0xFFFFFFFFFFLL) : (int64_t)s->b;
            fprintf(stderr, "[c54x] IQ-READ #%u addr=0x%04x val=0x%04x PC=0x%04x A=%lld B=%lld "
                    "T=%04x s=%p | AR3=%04x[%04x] AR4=%04x[%04x] AR5=%04x[%04x] insn=%u\n",
                    iqr, addr, val, s->pc, (long long)a, (long long)b, s->t, (void*)s,
                    s->ar[3], s->data[s->ar[3]], s->ar[4], s->data[s->ar[4]],
                    s->ar[5], s->data[s->ar[5]], s->insn_count);
            iqr++;
        }
        /* SPAN write-vs-read: at detection time, dump once the contiguous span
         * data[0x2a00..0x2a1f] (what the correlator can read) and bsp_buf[0..31]
         * (what the BSP wrote).
         *   both waveform    -> buffer fine, bug is AR3/correlator (reads [0] only)
         *   span [0] then DC -> PORTR delivery copies only [0] (stride/len)
         *   bsp_buf DC       -> the BSP cs16 conversion truncates. */
        static int span_done = 0;
        if (!span_done && s->insn_count > 60000000u) {
            span_done = 1;
            fprintf(stderr, "[c54x] SPAN-READ  data[0x2a00..0x2a1f] insn=%u:", s->insn_count);
            for (int _i = 0; _i < 32; _i++) fprintf(stderr, " %04x", s->data[0x2a00 + _i]);
            fprintf(stderr, "\n[c54x] SPAN-WRITE bsp_buf[0..31] (bsp_len=%d):", s->bsp_len);
            for (int _i = 0; _i < 32 && _i < s->bsp_len; _i++) fprintf(stderr, " %04x", s->bsp_buf[_i]);
            fprintf(stderr, "\n");
        }
    }
    /* MTTCG: guards DARAM access, since the DSP and ARM-OVLY can race.
     * Without MTTCG the mutex is uncontended and costs almost nothing. */
    qemu_mutex_lock(&calypso_pcb_daram_lock);
    uint16_t v = data_read_locked(s, addr);
    qemu_mutex_unlock(&calypso_pcb_daram_lock);
    dio_note(s, "R", addr, v);
    return v;
}

static void flow_log(const char *rw, uint16_t addr, uint16_t val, uint16_t pc, unsigned insn);

/* RMAP: aggregated map of the addresses READ by the PCs of a range. Mirror of
 * WMAP. */
struct c54x_g_rmap_s g_rmap[RMAP_PCS];
int      g_rmap_n;
uint32_t g_rmap_tot;
int      g_rmap_on = -1;
uint16_t g_rmap_pclo, g_rmap_pchi;

static void rmap_dump(void)
{
    fprintf(stderr, "[c54x] RMAP PC 0x%04x..0x%04x  reads=%u  PCs=%d%s\n",
            g_rmap_pclo, g_rmap_pchi, g_rmap_tot, g_rmap_n,
            g_rmap_n >= RMAP_PCS ? "  *** SATURATED ***" : "");
    for (int i = 0; i < g_rmap_n; i++) {
        fprintf(stderr, "[c54x] RMAP   PC=0x%04x n=%-7u reads 0x%04x..0x%04x  ex:",
                g_rmap[i].pc, g_rmap[i].n, g_rmap[i].amn, g_rmap[i].amx);
        for (int k = 0; k < g_rmap[i].na && k < 8; k++)
            fprintf(stderr, " %04x", g_rmap[i].a[k]);
        fprintf(stderr, "\n");
    }
}

static void rmap_note(uint16_t addr, uint16_t pc)
{
    if (g_rmap_on < 0) {
        const char *e = calypso_getenv("CALYPSO_RMAP");
        g_rmap_on = (e && atoi(e) > 0) ? 1 : 0;
        const char *lo = calypso_getenv("CALYPSO_RMAP_PCLO"), *hi = calypso_getenv("CALYPSO_RMAP_PCHI");
        g_rmap_pclo = lo ? (uint16_t)strtoul(lo, NULL, 0) : 0x9f00;
        g_rmap_pchi = hi ? (uint16_t)strtoul(hi, NULL, 0) : 0x9fff;
        if (g_rmap_on)
            fprintf(stderr, "[c54x] RMAP armed PC 0x%04x..0x%04x\n", g_rmap_pclo, g_rmap_pchi);
    }
    if (!g_rmap_on || pc < g_rmap_pclo || pc > g_rmap_pchi) return;

    int i;
    for (i = 0; i < g_rmap_n; i++) if (g_rmap[i].pc == pc) break;
    if (i == g_rmap_n) {
        if (g_rmap_n >= RMAP_PCS) return;
        g_rmap_n++;
        g_rmap[i].pc = pc; g_rmap[i].n = 0; g_rmap[i].na = 0;
        g_rmap[i].amn = 0xffff; g_rmap[i].amx = 0;
    }
    g_rmap[i].n++;
    if (addr < g_rmap[i].amn) g_rmap[i].amn = addr;
    if (addr > g_rmap[i].amx) g_rmap[i].amx = addr;
    if (g_rmap[i].na < 8) {
        int seen = 0;
        for (int k = 0; k < g_rmap[i].na; k++) if (g_rmap[i].a[k] == addr) { seen = 1; break; }
        if (!seen) g_rmap[i].a[g_rmap[i].na++] = addr;
    }
    if (++g_rmap_tot % 5000 == 0) rmap_dump();
}

static uint16_t data_read_locked(C54xState *s, uint16_t addr)
{
    /* All the read probes (DTASKD-WATCH .. FBWATCH-PAGE-RD: RMAP, FLOWTRACE,
     * read_stats, histograms, WATCH-READ, ...) only read and count: behind the
     * C54X_SONDES switch. The semantics (timers, MMR, API RAM, FORCE_3FAD_KERNEL
     * crutch) follow below. */
       /* C54X_SONDES: read probes */
    /* Timer registers (0x0024-0x0026) - read returns current value */
    if (addr == TIM_ADDR) return s->data[TIM_ADDR];
    if (addr == PRD_ADDR) return s->data[PRD_ADDR];
    if (addr == TCR_ADDR) {
        /* TCR: PSC is read from bits 9:6, rest from stored value */
        uint16_t tcr = s->data[TCR_ADDR] & ~TCR_PSC_MASK;
        tcr |= (s->timer_psc & 0xF) << TCR_PSC_SHIFT;
        return tcr;
    }

    /* MMR region */
    if (addr < 0x20) {
        switch (addr) {
        case MMR_IMR:  return s->imr;
        case MMR_IFR:
        {
            static int ifr_log = 0;
            if ((s->ifr & 0x0020) && ifr_log < 10) {
                /* bit 5 = BRINT0 per C54X header (vec 21). */
                C54_LOG("IFR READ=0x%04x (BRINT0 pending) PC=0x%04x", s->ifr, s->pc);
                ifr_log++;
            }
            return s->ifr;
        }
        case MMR_ST0:  return s->st0;
        case MMR_ST1:  return s->st1;
        case MMR_AL:   return (uint16_t)(s->a & 0xFFFF);
        case MMR_AH:   return (uint16_t)((s->a >> 16) & 0xFFFF);
        case MMR_AG:   return (uint16_t)((s->a >> 32) & 0xFF);
        case MMR_BL:   return (uint16_t)(s->b & 0xFFFF);
        case MMR_BH:   return (uint16_t)((s->b >> 16) & 0xFFFF);
        case MMR_BG:   return (uint16_t)((s->b >> 32) & 0xFF);
        case MMR_T:    return s->t;
        case MMR_TRN:  return s->trn;
        case MMR_AR0: case MMR_AR1: case MMR_AR2: case MMR_AR3:
        case MMR_AR4: case MMR_AR5: case MMR_AR6: case MMR_AR7:
            return s->ar[addr - MMR_AR0];
        case MMR_SP:   return s->sp;
        case MMR_BK:   return s->bk;
        case MMR_BRC:  return s->brc;
        case MMR_RSA:  return s->rsa;
        case MMR_REA:  return s->rea;
        case MMR_PMST: return s->pmst;
        case MMR_XPC:  return s->xpc;
        default: return 0;
        }
    }

    /* API RAM (shared with ARM) */
    if (addr >= C54X_API_BASE && addr < C54X_API_BASE + C54X_API_SIZE) {
        if (s->api_ram) {
            uint16_t val = s->api_ram[addr - C54X_API_BASE];
            /* Log ALL API reads during interrupt handler (first 100) */
            static int api_rd_log = 0;
            if (api_rd_log < 100 && s->insn_count > 66000) {
                C54_LOG("API RD [0x%04x] = 0x%04x PC=0x%04x insn=%u",
                        addr, val, s->pc, s->insn_count);
                api_rd_log++;
            }
            return val;
        }
    }

    /* Log data reads during SINT17 handler (PC in 0xFFC0-0xFFFF) */
    if (s->pc >= 0xFFC0 && s->insn_count > 66090) {
        static int handler_rd_log = 0;
        if (handler_rd_log < 30) {
            C54_LOG("H_RD [0x%04x]=0x%04x PC=0x%04x", addr, s->data[addr], s->pc);
            handler_rd_log++;
        }
    }

    /* PROBE-3FAD-GATE (gate CALYPSO_PROBE_3FAD_GATE, cap 200, no cost when OFF):
     * captures the exact value read by BITF *(0x3fad),#0x8000 at 0x8753, the only
     * lock on the FB dispatcher (CC 0xa0a0 -> kernel 0xa076). Nothing else blocks
     * the sweep, so bit15 of 0x3fad alone decides.
     *   val & 0x8000      -> TC=1, the kernel runs.
     *   val & 0x8000 == 0 while RX-FBFLAGS set it -> a per-frame clearer
     *   (76f8 3fad 0000, XPC=0 at 0xace8/0xad04/0xad24 or XPC=2 overlay at
     *   0x28040/0x282d0) wiped it between the BSP write and the DSP sweep. */
    if (addr == 0x3fad && s->pc == 0x8753 && calypso_rxfb_fired) {  /* gated on RX-FBFLAGS having actually set 3fad bit15 */
        static int p3_en = -1; static unsigned p3_n = 0;
        if (p3_en < 0) p3_en = calypso_gate("CALYPSO_PROBE_3FAD_GATE", 0);
        if (p3_en && p3_n < 200) {
            p3_n++;
            fprintf(stderr, "[c54x] PROBE-3FAD-GATE @0x8753 val=0x%04x bit15=%d "
                    "(=>TC/kernel) task_md0=0x%04x xpc=%d insn=%u\n",
                    s->data[0x3fad], !!(s->data[0x3fad] & 0x8000),
                    s->data[0x0804], s->xpc, s->insn_count);
        }
        /* @BEQUILLE - FORCE_3FAD_KERNEL  (CALYPSO_FORCE_3FAD_KERNEL, default OFF)
         *   masque  : the producer of the "burst ready" flag data[0x3fad] bit15.
         *             A per-frame clearer (76f8 3fad 0000) wipes it between the
         *             BSP write and the DSP sweep; this re-sets it on the read
         *             path at 0x8753 so the BITF sees TC=1 -> CC 0xa0a0 ->
         *             kernel 0xa076.
         *   retirer : once the native setter (RX/BRINT0 chain) holds bit15 until
         *             the BITF at 0x8753, i.e. when PROBE_3FAD_GATE sees bit15=1
         *             without this gate.
         *   NB      : conditioned on calypso_rxfb_fired, set by CALYPSO_RX_FBFLAGS.
         */
        { static int _fk = -1; if (_fk < 0) _fk = calypso_gate("CALYPSO_FORCE_3FAD_KERNEL", 0);
          if (_fk && calypso_rxfb_fired) s->data[0x3fad] |= 0x8000; }
    }

    return s->data[addr];
}

static void data_write_locked(C54xState *s, uint16_t addr, uint16_t val);

/* Stack-write ring (ORPHAN trace): records data writes into the stack area so
 * that, at the POPM ST0 at 0xf48b, the writer of the popped slot can be named
 * (clobber below SP, circular / dual-operand family). No writer at dump time
 * means nobody wrote the slot in this frame: the slot is stale and SP is
 * misaligned (a POP with no matching PUSH). */
StkwEv   g_stkw_ring[STKW_RING_N];
unsigned g_stkw_idx  = 0;
int      g_orphan_on = -1;
static void stkw_rec(C54xState *s, uint16_t addr, uint16_t val)
{
    if (g_orphan_on < 0) g_orphan_on = calypso_gate("CALYPSO_ORPHAN", 0);  /* own env, outside CALYPSO_DEBUG: the master gate stays 0 */
    if (!g_orphan_on) return;
    if (addr < 0x1000 || addr > 0x6000) return;   /* stack area (SP drifts 0x1100 -> 0x56xx) */
    StkwEv *e = &g_stkw_ring[g_stkw_idx % STKW_RING_N];
    e->addr = addr; e->val = val; e->pc = s->pc; e->op = prog_fetch(s, s->pc);
    g_stkw_idx++;
    /* Track-value: names the CALL/push that lays down the orphan value (default
     * 0x3125, override with CALYPSO_TRACK_STKVAL=0xNNNN), to be correlated with
     * RCD at 0x765c and POPM at 0xf48b in insn order. */
    {
        static int tval = -2;
        if (tval == -2) {
            const char *te = calypso_getenv("CALYPSO_TRACK_STKVAL");
            tval = (te && *te) ? (int)strtol(te, NULL, 0) : 0x3125;
        }
        if (tval >= 0 && val == (uint16_t)tval)
            fprintf(stderr, "[c54x] STK-PUSH val=0x%04x addr=0x%04x PC=0x%04x op=0x%04x SP=0x%04x insn=%u\n",
                    val, addr, s->pc, prog_fetch(s, s->pc), s->sp, s->insn_count);
    }
}

/* SCRATCH-WR (CALYPSO_SCRATCH_WR, default OFF, read-only) - is the FIRS
 * coefficient table ever written?
 * Measured: prog[0x61..0x66]=0xF4E4 (filler) and data[0x61..0x66]=0 at execution
 * time. Program space 0x0000-0x6FFF is covered by no ROM file (PROM0 starts at
 * 0x7000), and that is exactly where pmad=0x61 falls.
 *   no write   -> a ROM segment is missing
 *   late write -> an ordering problem
 * Every write in BOTH spaces is stamped with insn and PC, with a periodic
 * summary so that "nothing written" cannot be read as "probe silent". */
static int scratchwr_on(void)
{
    static int g = -1;
    if (g < 0) {
        g = calypso_gate("CALYPSO_SCRATCH_WR", 0);
        fprintf(stderr, "[c54x] SCRATCH-WR %s: writes to 0x0060-0x007F "
                "(DARAM scratch-pad + PROGRAM space via MVDP) — area of the "
                "FIRS coefficients (pmad=0x0061)\n",
                g ? "ACTIVE" : "INACTIVE (default)");
    }
    return g;
}

void scratchwr_note(C54xState *s, uint16_t a, uint16_t v, const char *espace)
{
    if (!scratchwr_on()) return;
    /* The cap is PER ADDRESS, never global: a global 40-line cap is consumed by
     * data[0x74] around insn 5000-10000, so the coefficient writes (MVDD at insn
     * ~1376674) never print and the cap reads as an absence. */
    int zone = -1;
    if (a >= 0x0060 && a <= 0x007F)      zone = 0;   /* destination */
    else if (a >= 0x2CB0 && a <= 0x2CBF) zone = 1;   /* table SOURCE */
    if (zone < 0) return;

    static unsigned long long cum[2] = {0, 0};
    static unsigned long long cum_coef = 0;   /* 0x0061..0x0066 only */
    static unsigned long long cum_src  = 0;   /* 0x2CB9..0x2CBF only */
    static unsigned char shown[2][0x20];

    cum[zone]++;
    if (a >= 0x0061 && a <= 0x0066) cum_coef++;
    if (a >= 0x2CB9 && a <= 0x2CBF) cum_src++;

    unsigned idx = (zone == 0) ? (unsigned)(a - 0x0060) : (unsigned)(a - 0x2CB0);
    if (idx < 0x20 && shown[zone][idx] < 3) {
        shown[zone][idx]++;
        fprintf(stderr, "[c54x] SCRATCH-WR %s[0x%04x] <- 0x%04x PC=0x%04x insn=%u%s\n",
                espace, a, v, s->pc, s->insn_count,
                (a >= 0x0061 && a <= 0x0066) ? "  <<<< COEFFICIENTS (destination)" :
                (a >= 0x2CB9 && a <= 0x2CBF) ? "  <<<< SOURCE of the table" : "");
    }
    if (((cum[0] + cum[1]) % 500) == 0)
        fprintf(stderr, "[c54x] SCRATCH-WR summary: scratch(0x60-0x7F)=%llu "
                "source(0x2CB0-0x2CBF)=%llu | of which coefficients(0x61-0x66)=%llu "
                "useful source(0x2CB9-0x2CBF)=%llu\n",
                (unsigned long long)cum[0], (unsigned long long)cum[1],
                (unsigned long long)cum_coef, (unsigned long long)cum_src);
}

/* origin of the last TOA written by the ROM (see the probe on 0x08fa) */
int g_toa_grille = -1, g_toa_valeur = 0;
unsigned g_toa_seq = 0;

uint16_t g_piege_pile_sp; int g_piege_pile_on;   /* see data_write */
void data_write(C54xState *s, uint16_t addr, uint16_t val)
{
    /* STACK TRAP: a `ret` reading 0 at its return address (e.g. PROM1 0x1e9bd, SP=0x5abb) right
     * after an interrupt sends PC -> 0x0000 and loses the DSP. Between the entry of an interrupt
     * and its RETE, every write into the 4 words above the SP of the interrupted code (where it
     * keeps its return addresses) is traced, with the ring. g_piege_pile_on: calypso_c54x.c
     * (interrupt entry), c54x_exec.c (RETE). CALYPSO_C54X_PIEGE_PILE=0 disables. */
    {
        extern uint16_t g_piege_pile_sp; extern int g_piege_pile_on;
        static int on = -1;
        if (on < 0) on = calypso_gate("CALYPSO_C54X_PIEGE_PILE", 1);
        if (on && g_piege_pile_on && (uint16_t)(addr - g_piege_pile_sp) < 4u && s->insn_count > 3000000) {
            static unsigned n;
            if (n++ < 12) {
                printf("  [piege-pile] data[0x%04x] %04x -> %04x during the IRQ (interrupted SP 0x%04x) pc=0x%04x xpc=%u op=0x%04x "
                       "SP=%04x DP=%03x ST1=%04x AR0..7=%04x %04x %04x %04x %04x %04x %04x %04x insn=%u [%u]\n",
                       addr, s->data[addr], val, g_piege_pile_sp, s->pc, s->xpc, s->prog[s->pc], s->sp, s->st0 & 0x1ff,
                       s->st1, s->ar[0], s->ar[1], s->ar[2], s->ar[3], s->ar[4], s->ar[5], s->ar[6], s->ar[7],
                       s->insn_count, n);
                if (n <= 2) { extern void c54x_anneau_vider_stdout(const char *etiquette, unsigned n_max);
                              c54x_anneau_vider_stdout("piege-pile", 200); }
            }
        }
    }
    /* GUARD 0x3d89: write pointer of the 232-word circular buffer at 0x4d00
     * (init 0x90c0, advanced at 0x9173, copies 28 words of the DMA buffer
     * 0x0cce on every TCH frame). If it lands in 0x08xx the buffer overlaps the
     * W/R pages and the NDB of the API RAM (d_debug_ptr 0x08dc overwritten ->
     * STL into SP from 0xb522, DSP lost). The first writes outside
     * 0x4d00..0x4dff are logged, with enough context to trace the cause. */
    if (addr == 0x3d89 && (val & 0xff00) != 0x4d00) {
        static unsigned n;
        if (n++ < 12)
            printf("  [garde-3d89] data[0x3d89] <- 0x%04x (was 0x%04x) PC=0x%04x DP=0x%03x ST0=0x%04x "
                    "ST1=0x%04x SP=0x%04x IMR=0x%04x IFR=0x%04x AR2=0x%04x BK=0x%04x insn=%u\n",
                    val, s->data[0x3d89], s->pc & 0xffff, s->st0 & 0x1ff, s->st0, s->st1, s->sp,
                    s->imr, s->ifr, s->ar[2], s->bk, s->insn_count), fflush(stdout);
    }
    /* [etat-tch] data[0x3fba]: state of the PROM0 TCH machine (be3e: list = 0xde27 + state*12 +
     * (fn%26)/2). -1 (init: b456, c442, c8e1, PDROM e210); a dispatcher run without st #0 then
     * reads a list outside the table (entry 0x01f6, DSP stuck). Logged: who writes it, from
     * where, with d_ctrl_tch/d_task_d. */
    if (addr == 0x3fba && val != s->data[0x3fba] && s->insn_count > 3000000) {
        static unsigned n;
        if (n++ < 80) {
            const uint16_t *w0 = &s->data[0x0800], *w1 = &s->data[0x0814];
            printf("  [etat-tch] 3fba %d -> %d PC=0x%04x xpc=%u | W0 task_d=%u ctrl_tch=%04x d_fn=%04x | W1 task_d=%u ctrl_tch=%04x d_fn=%04x | 4364=%u 3fb8=%04x insn=%u\n",
                   (int16_t)s->data[0x3fba], (int16_t)val, s->pc & 0xffff, s->xpc, w0[0], w0[9], w0[8], w1[0], w1[9], w1[8],
                   s->data[0x4364], s->data[0x3fb8], s->insn_count);
        }
    }
    /* [base-tch] base of the TCH state table (b928: 0xde57 if data[0x3fab] bit8, otherwise 0xde27
     * at b930). 0xde57 + state 4 -> list 0xbc5a (outside the table). Logged: who sets 0xde57 and
     * with which page (0x3fc1, word 9 = d_ctrl_tch, bit15 = B_SUBCHANNEL -> b829 orm #256,*(0x3fab)). */
    if (addr == 0x4366 && val == 0xde57 && s->insn_count > 3000000) {
        static unsigned n;
        if (n++ < 40) {
            uint16_t pg = s->data[0x3fc1];
            printf("  [base-tch] 4366 <- de57 PC=0x%04x 3fab=%04x 3fc1=%04x word9=%04x word0=%04x 3fba=%d 4364=%u insn=%u\n",
                   s->pc & 0xffff, s->data[0x3fab], pg, s->data[(uint16_t)(pg + 9)], s->data[pg],
                   (int16_t)s->data[0x3fba], s->data[0x4364], s->insn_count);
        }
    }
    if (addr == 0x3fab && (val & 0x100) && !(s->data[0x3fab] & 0x100) && s->insn_count > 3000000) {
        static unsigned n;
        if (n++ < 40) {
            uint16_t pg = s->data[0x3fc1];
            printf("  [base-tch] 3fab bit8 <- 1 (%04x) PC=0x%04x 3fc1=%04x word9=%04x word0=%04x 3fba=%d 4364=%u insn=%u\n",
                   val, s->pc & 0xffff, pg, s->data[(uint16_t)(pg + 9)], s->data[pg], (int16_t)s->data[0x3fba],
                   s->data[0x4364], s->insn_count);
        }
    }
    {                     /* see calypso_c54x.h */
        /* the one functional substitution of the slow path: a_pm from the
         * measured downlink magnitude (CALYPSO_PM_RSSI, default 1) */
        static int rssi_on = -1;
        if (rssi_on < 0) rssi_on = calypso_gate("CALYPSO_PM_RSSI", 1);
        /* [2026-12-03] ONLY ONCE THE L1 OF THE ROM RUNS (an IDLE executed since the reset). The
         * power model stands in for the measurement that L1 stores in a_pm / D_PM. A boot loader
         * is not that L1: the osmocom-bb DSP dumper (bl_stage3.S, never idle) uses the whole API
         * RAM as its transfer buffer, through gadgets of the ROM, and six words of every block
         * came out as the model (0x0980) instead of the memory read. */
        const bool rom_ecrit = s->idle_vu;
        if (rom_ecrit && rssi_on && ((addr >= 0x0834 && addr <= 0x0836) || (addr >= 0x0848 && addr <= 0x084A)))
            val = calypso_bsp_rssi_apm_suivante(NULL);   /* next window, in order (calypso_bsp.c) */
        if (rom_ecrit && (addr == 0x0831 || addr == 0x0845)) val = calypso_bsp_air_dpm(val);   /* D_PM, realistic air */
        /* mailbox monitor also on the fast path (see data_read) */
        calypso_mbx(MBX_DSP_WR, addr, val, s->data[addr], s->pc, 0, s->insn_count);
        data_write_locked(s, addr, val);
        return;
    }
    scratchwr_note(s, addr, val, "data");
    {   /* HANDLER-WATCH - CALYPSO_DISPATCH_PROBE=1, read-only.
         *
         * data[0x43d8] is the CURRENT handler slot; the dispatcher does
         *     0xb01c  ld   *(0x43d8), A
         *     0xb01e  cala A
         * and [2026-08-03] it always calls 0xab38, the shared RET of empty slots.
         * The whole RX chain therefore reduces to who writes this cell, and why
         * never 0xa5cd.
         *
         * Watching the WRITE rather than a PC is deliberate: a PC watch is easy
         * to aim at the operand instead of the instruction, and watching the cell
         * also catches writers that have not been identified yet. */
        static int _hw = -1;
        if (_hw < 0) _hw = calypso_gate("CALYPSO_DISPATCH_PROBE", 0);
        if (_hw && addr == 0x43d8) {
            static unsigned long long _n = 0;
            uint16_t old = s->data[addr];
            if (old != val || _n < 8) {
                _n++;
                fprintf(stderr, "[dispatch] *** data[0x43d8] : 0x%04x -> 0x%04x "
                        "by PC=0x%04x%s  (data[0x43b0]=0x%04x) insn=%u\n",
                        old, val, s->pc,
                        (val == 0xa5cd) ? "  <<< RX ARMING INSTALLED!" :
                        (val == 0xab38) ? "  (shared RET = empty slot)" : "",
                        s->data[0x43b0], s->insn_count);
            }
        }
    }
    /* Mailbox monitor (calypso_mailbox.h). Must stay FIRST: s->data[addr] still
     * holds the old value here. Costs one inline int test when off, and
     * data_write is a hot path. */
    calypso_mbx(MBX_DSP_WR, addr, val, s->data[addr], s->pc, 0, s->insn_count);

    /* WATCH-ACD (gate CALYPSO_WATCH_ACD): does the DSP write a_cd by opcode?
     * A_CD-WR (watch_write_zone_check, 0x09d2..0x09e0) already covers the zone
     * ungated and logs the first 500 writes; it is the reference, WATCH-ACD only
     * a targeted duplicate. */
    if (addr >= 0x09D0 && addr <= 0x09DE) {
        static int _wac = -1;
        if (_wac < 0) _wac = calypso_gate("CALYPSO_WATCH_ACD", 0);
        if (_wac) { static unsigned _nac = 0;
            if (_nac++ < 60)
                fprintf(stderr, "[c54x] WATCH-ACD DSP-opcode-write data[0x%04x]=0x%04x (was 0x%04x) PC=0x%04x insn=%u\n",
                        addr, val, s->data[addr], s->pc, s->insn_count); }
    }
    /* WATCH-2A00 (gate CALYPSO_WATCH_2A00): traces every OPCODE write to the IQ
     * buffer 0x2a00..0x2a07. feed_iq writes s->data[] directly, bypassing
     * data_write, so anything seen here is a DSP opcode writer; s=%p lets the
     * pointer be compared with feed_iq's. */
    if (addr >= 0x2a00 && addr <= 0x2a07) {
        static int _w2a = -1;
        if (_w2a < 0) _w2a = calypso_gate("CALYPSO_WATCH_2A00", 0);
        if (_w2a) {
            static unsigned _n2a = 0;
            if (_n2a++ < 80)
                fprintf(stderr, "[c54x] WATCH-2A00 opcode-write data[0x%04x]=0x%04x "
                        "(was 0x%04x) PC=0x%04x s=%p insn=%u\n",
                        addr, val, s->data[addr], s->pc, (void*)s, s->insn_count);
        }
    }
    /* WATCH-9200 (gate CALYPSO_WATCH_9200): the demod (0x9fab-0x9fb5) reads
     * 0x9210-0x9218 / 0x9260-0x9261 as its IQ source, but they stay constant
     * (0xff06/0x04a3), leaving workzone 0x2a00 flat. Traces every opcode write
     * to the region to find whether anything feeds it per frame, and from where. */
    if ((addr >= 0x9210 && addr <= 0x9220) || (addr >= 0x9260 && addr <= 0x9262)) {
        static int _w92 = -1;
        if (_w92 < 0) _w92 = calypso_gate("CALYPSO_WATCH_9200", 0);
        if (_w92) {
            static unsigned _n92 = 0;
            if (_n92++ < 80)
                fprintf(stderr, "[c54x] WATCH-9200 opcode-write data[0x%04x]=0x%04x (was 0x%04x) PC=0x%04x insn=%u\n",
                        addr, val, s->data[addr], s->pc, s->insn_count);
        }
    }
    /* WATCH-RESULT (gate CALYPSO_WATCH_RESULT): traces OPCODE writes to the
     * native FB result cells, confirmed against the osmocom NDB layout -
     * d_fb_det 0x08F8, a_sync_demod TOA/PM/ANGLE/SNR 0x08FA..0x08FD. Shows what
     * the native correlator produces even while d_fb_det stays 0. */
    if (addr >= 0x08F8 && addr <= 0x08FD) {
        static int _wr = -1;
        if (_wr < 0) _wr = calypso_gate("CALYPSO_WATCH_RESULT", 0);
        if (_wr) {
            static unsigned _nr = 0;
            const char *_nm = (addr==0x08F8)?"d_fb_det":(addr==0x08F9)?"d_fb_mode":
                              (addr==0x08FA)?"TOA":(addr==0x08FB)?"PM":
                              (addr==0x08FC)?"ANGLE":"SNR";
            if (_nr++ < 120)
                fprintf(stderr, "[c54x] WATCH-RESULT data[0x%04x]=%-8s 0x%04x (was 0x%04x) PC=0x%04x insn=%u\n",
                        addr, _nm, val, s->data[addr], s->pc, s->insn_count);
        }
    }
    /* WATCH-0810 (gate CALYPSO_WATCH_0810): traces every DSP-side write to
     * data[0x0810] (d_ctrl_system, B_TASK_ABORT is bit15) with the writing PC.
     * Companion of ARM-WRITE-0810 on the trx side: together they say who re-sets
     * bit15 after the ARM clears it. The CTRLSYS wire writes s->data[] directly,
     * bypassing data_write, so its absence here identifies it as the re-setter.
     * Cap 200. */
    if (addr == 0x0810) {
        static int w810 = -1;
        if (w810 < 0) w810 = calypso_gate("CALYPSO_WATCH_0810", 0);
        if (w810) {
            static unsigned n810 = 0;
            if (n810++ < 200)
                fprintf(stderr, "[c54x] WATCH-0810 DSP-write data[0x0810]=0x%04x "
                        "(was 0x%04x) PC=0x%04x insn=%u\n",
                        val, s->data[0x0810], s->pc, s->insn_count);
        }
    }
    /* WRITE-WATCH (read-only, cap 80): who writes 0x434f (FIFO write pointer),
     * 0x434e (FIFO read pointer) and 0x3f6d (go-live soft vector), and from which
     * PC. Separates an active write from a leftover reset value: whether the FIFO
     * is really initialized, and whether the soft vector is actively pointed at
     * 0xa4df. */
    if (addr == 0x434f || addr == 0x434e || addr == 0x3f6d) {
        static unsigned ww = 0;
        if (ww++ < 80)
            fprintf(stderr, "[c54x] WRITE-WATCH data[0x%04x] <- 0x%04x PC=0x%04x insn=%u\n",
                    addr, val, s->pc, s->insn_count);
    }
    /* F70-SETBIT1 (read-only, cap 40): bit1 of data[0x3f70] is the flag that
     * leaves the wait loop (tested at 0xa4d4, RET if TC). Logs only when bit1
     * (0x0002) is written; never firing means the DSP never raises "frame ready".
     * Known writers of 0x0002: 0x710c, 0xa5bd, 0xb3ef, 0xde9c. */
    if (addr == 0x3f70 && (val & 0x0002)) {
        static unsigned f70 = 0;
        if (f70++ < 40)
            fprintf(stderr, "[c54x] F70-SETBIT1 data[0x3f70] 0x%04x->0x%04x PC=0x%04x insn=%u\n",
                    s->data[0x3f70], val, s->pc, s->insn_count);
    }
    /* VEC-INSTALL (read-only, cap 200): the runtime vector table lives in DARAM
     * at 0x0080 (IPTR=1, OVLY). Measured cold: vec19 (FRAME) at 0xcc and vec21
     * (BRINT0) at 0xd4 are RETE (0xf4eb) / NOP stubs, while vec17/20/22/24..
     * carry real handlers (FB 0xf8xx). Watches the 8 words of those two slots
     * plus any word 0 of the table [0x80..0xFC] receiving an FB branch (0xf8xx),
     * to say whether the firmware ever installs a real branch there, and when. */
    if ((addr >= 0x00cc && addr <= 0x00cf) || (addr >= 0x00d4 && addr <= 0x00d7) ||
        ((addr >= 0x0080 && addr <= 0x00ff) && ((addr & 3) == 0) &&
         (val & 0xFF80) == 0xF880)) {
        static unsigned vi = 0;
        if (vi++ < 200) {
            int vec = (addr - 0x0080) / 4;
            int word = (int)((addr - 0x0080) & 3);
            fprintf(stderr, "[c54x] VEC-INSTALL vec%d@0x%04x w%d <- 0x%04x %s PC=0x%04x insn=%u\n",
                    vec, addr, word, val,
                    (vec==19?"<FRAME":(vec==21?"<BRINT0":"")),
                    s->pc, s->insn_count);
        }
    }
    /* TASKTAB-WR (read-only): who seeds data[0x4c5b/0x4c5c], the task table read
     * by LD *(0x4c5c),A followed by CALA, expected to come from the FRAME handler
     * at 0xA04C. No write means never seeded: CALA with A=0 lands in the boot
     * stub. */
    if (addr >= 0x4c5b && addr <= 0x4c5d) {
        static unsigned ttab_n = 0;
        if (ttab_n++ < 80)
            fprintf(stderr, "[c54x] TASKTAB-WR data[0x%04x] <- 0x%04x PC=0x%04x insn=%u\n",
                    addr, val, s->pc, s->insn_count);
    }
    /* ARM<->DSP coherence sentinel (CALYPSO_FBDET_SENTINEL=1): forces every DSP
     * write of d_fb_det (0x08f8) to 0xDEAD. The ARM reads that word through
     * arm=0x01f0 -> s->dsp->data[0x08f8] (calypso_trx.c), so the "ARM RD
     * d_fb_det" probe (TRX token) then shows:
     *   ARM reads 0xDEAD -> same cell, memory is coherent; look at PM/threshold.
     *   ARM reads 0x0000 -> ARM<->DSP desync. */
    {
        static int sent = -1;
        if (sent < 0) { const char *e = calypso_getenv("CALYPSO_FBDET_SENTINEL"); sent = e ? atoi(e) : 0;
            if (sent==1) fprintf(stderr, "[c54x] FBDET-SENTINEL=1 FORCE: data[0x08f8] forced to 0xDEAD\n");
            else if (sent==2) fprintf(stderr, "[c54x] FBDET-SENTINEL=2 MONITOR: logs the real value written to 0x08f8 (no forcing)\n"); }
        {
            /* Force a_pm (rxlev) on the array the ARM actually reads:
             * calypso_trx.c reads s->dsp->data[off/2+0x800], not api_ram. The
             * DSP writes 0 there (no real measurement), so the calibrated
             * trf6151 value is substituted to keep rxlev stable. */
            {
                /* Hardware RSSI integrator model - the native pm_meas. On
                 * real Calypso the PM task (md=1) does NOT compute a_pm from
                 * the samples: the DSP zero-fills the result page (PROM0
                 * 0xb446, `stl *AR1+,A` in rptb 80), then an integrator reads a
                 * power register on the ABB/RF side and posts a_pm. That
                 * register is not in the modelled ADC, so it is derived from
                 * the real downlink magnitude the BSP measures. The
                 * MAV_REF -> RF_REF anchor is frontend calibration, like the
                 * trf6151 gain, not a decreed value: two different signals give
                 * two different a_pm. */
                static int rssi_on = -1;
                if (rssi_on < 0) {
                    rssi_on = calypso_gate("CALYPSO_PM_RSSI", 1);
                }
                /* db_r layout: d_task_ra(7), a_serv_demod[4](8..11),
                 * a_pm[3](12..14), a_sch[5](15..19). a_pm read page 0 = word 12
                 * = data[0x28+12+0x800] = data[0x834..0x836]; page 1 =
                 * data[0x3C+12+0x800] = data[0x848..0x84A]. 0x830/0x844 are
                 * a_serv_demod, not a_pm. */
                const bool rom_ecrit = s->idle_vu;   /* see the fast path above */
                if (rom_ecrit && rssi_on && ((addr >= 0x0834 && addr <= 0x0836) ||
                            (addr >= 0x0848 && addr <= 0x084A))) {
                    val = calypso_bsp_rssi_apm_suivante(NULL);   /* next window, in order (calypso_bsp.c) */
                }
                if (rom_ecrit && (addr == 0x0831 || addr == 0x0845)) val = calypso_bsp_air_dpm(val);   /* D_PM, realistic air */
            }
        }
        if (sent && addr == 0x08f8) {
            uint16_t orig = val;
            if (sent == 1) val = 0xDEAD;   /* FORCE mode (coherence test) */
            static unsigned sn = 0;
            if (sn++ < 40 || (sn % 2000) == 0)
                fprintf(stderr, "[c54x] FBDET-SENTINEL #%u DSP write d_fb_det[0x08f8] orig=0x%04x%s PC=0x%04x insn=%u\n",
                        sn, orig, (sent==1) ? " ->0xDEAD" : " (monitor)", s->pc, s->insn_count);
        }
    }
    stkw_rec(s, addr, val);   /* ORPHAN: stack-write ring */
    /* ORPHAN: tracks direct stores in [0x1100..0x1140] (legitimate vector vs
     * untouched). Slots above SP_base are never reached by a push. */
    if (addr >= STKSLOT_LO && addr <= STKSLOT_HI) {
        int _si = addr - STKSLOT_LO;
        g_stkslot_wpc[_si] = s->pc;
        g_stkslot_wop[_si] = prog_fetch(s, s->pc);
        g_stkslot_written[_si] = 1;
    }
    /* MVPD overlay occupancy : count writes to [0x0080..0x27FF] during
     * boot phase. Env-gated CALYPSO_MVPD_TRACE=1. */
    if (g_mvpd_trace_enabled > 0) {
        mvpd_trace_record(addr);
    }
    /* FBMODE-WR: who writes d_fb_mode (0x08f9) and with which value (wide vs
     * narrow search)? Switching to narrow after the boot reject means no more
     * cold acquisition. */
    if (addr == 0x08f9) {
        static unsigned fm = 0;
        if (fm < 40) {
            fprintf(stderr, "[c54x] FBMODE-WR #%u d_fb_mode <- 0x%04x PC=0x%04x insn=%u\n",
                    fm, val, s->pc, s->insn_count);
            fm++;
        }
    }
    /* FBWATCH (env CALYPSO_FBWATCH, resolved once, outside the master gate) */
    if (g_fbwatch_on < 0) g_fbwatch_on = calypso_gate("CALYPSO_FBWATCH", 0);
    if (g_fbwatch_on) {
        /* (1) who writes the FB dispatch flag (data[0x60..0x70] / 0x3dc0..2)? */
        if ((addr >= 0x0060 && addr <= 0x0070) || (addr >= 0x3dc0 && addr <= 0x3dc2)) {
            static unsigned wf = 0;
            if (wf++ < 80)
                fprintf(stderr, "[c54x] FBWATCH-FLAG data[0x%04x] <- 0x%04x PC=0x%04x insn=%u%s\n",
                        addr, val, s->pc, s->insn_count, val ? "  *** NON-ZERO ***" : "");
        }
        /* (3) does the DSP ever write an FB detection (d_fb_det 0x08f8 non-zero)? */
        if (addr == 0x08f8 && val) {
            static unsigned wd = 0;
            if (wd++ < 40)
                fprintf(stderr, "[c54x] FBWATCH-DET d_fb_det <- 0x%04x PC=0x%04x insn=%u\n",
                        val, s->pc, s->insn_count);
        }
        /* (5) the producer flag: who writes data[0x585f], the foreground/ISR
         * status word? bit7 (0x0080) is polled by the foreground at 0xf7af,
         * bit8 (0x0100) by the ISRs. Never written, or bit7 never set, means the
         * flag has no producer. */
        if (addr == 0x585f) {
            static unsigned w5 = 0;
            if (w5++ < 80)
                fprintf(stderr, "[c54x] FBWATCH-585F data[0x585f] <- 0x%04x PC=0x%04x insn=%u%s\n",
                        val, s->pc, s->insn_count, (val & 0x0080) ? "  *** BIT7 SET ***" : "");
        }
        /* is the dispatch table populated? data[0x4c5b] = BACC A target at 0x7127 */
        if (addr == 0x4c5b) {
            static unsigned wt = 0;
            if (wt++ < 20)
                fprintf(stderr, "[c54x] FBWATCH-INITTAB-WR data[0x4c5b] <- 0x%04x PC=0x%04x insn=%u\n",
                        val, s->pc, s->insn_count);
        }
    }
    /* ANGLE-WR: who writes a_sync_demod ANGLE (0x08fc), TOA (0x08fa) and SNR
     * (0x08fd), the output of the real FCCH frequency detector. Captures A/B
     * (complex correlation) and the reference pointers AR3/4/5 at the store, to
     * name the actual frequency-correlation site. Cap 40. */
    /* [2026-09-19] A_SCH-WR: which R page does the ROM write its SB result to,
     * and what does d_dsp_page say at that instant? a_sch[0,1,3,4] sit at
     * 0x0837..0x083b (R page 0) and 0x084b..0x084f (R page 1) per calypso_api.h
     * (API_R_PAGE + RP_A_SCH). If the ROM writes the page the firmware is not
     * reading, the firmware decodes a stale cell -- which is what an SB result
     * that is wrong yet repeatable looks like. */
    if ((addr >= 0x0837 && addr <= 0x083b) || (addr >= 0x084b && addr <= 0x084f)) {
        static unsigned sw = 0;
        if (val != 0 && sw < 120) {
            int pg = (addr >= 0x084b);
            fprintf(stderr, "[c54x] A_SCH-WR #%u page=%d [0x%04x]<-0x%04x "
                    "d_dsp_page=0x%04x PC=0x%04x insn=%u\n",
                    sw, pg, addr, val, s->data[0x08d4], s->pc, s->insn_count);
            sw++;
        }
    }
    if (addr >= 0x08fa && addr <= 0x08fd) {
        static unsigned aw = 0, awz = 0;
        /* [2026-09-19] Only the NON-ZERO stores are of interest, and the cap of
         * 40 never reached them: measured, the first 40 writes are all 0x0000
         * from a single clearing site (PC 0xb2cf/b2d2/b2d5/b2d8, the four cells
         * in four consecutive instructions), so the probe filled up on the
         * memset and never showed the detector. Zeros are counted and reported
         * once every 2000 instead. */
        if (val == 0) {
            if (++awz % 2000 == 1)
                fprintf(stderr, "[c54x] ANGLE-WR (zeroing x%u, PC=0x%04x)\n",
                        awz, s->pc);
        } else if (aw < 200) {
            int64_t a = (s->a & 0x8000000000LL) ? (int64_t)(s->a | ~0xFFFFFFFFFFLL) : (int64_t)s->a;
            int64_t b = (s->b & 0x8000000000LL) ? (int64_t)(s->b | ~0xFFFFFFFFFFLL) : (int64_t)s->b;
            const char *nm = addr==0x08fa?"TOA":addr==0x08fb?"PM":addr==0x08fc?"ANGLE":"SNR";
            fprintf(stderr, "[c54x] ANGLE-WR #%u %s[0x%04x]<-0x%04x PC=0x%04x A=%lld B=%lld T=%04x | "
                    "AR2=%04x[%04x] AR3=%04x[%04x] AR4=%04x[%04x] AR5=%04x[%04x] insn=%u\n",
                    aw, nm, addr, val, s->pc, (long long)a, (long long)b, s->t,
                    s->ar[2], s->data[s->ar[2]], s->ar[3], s->data[s->ar[3]],
                    s->ar[4], s->data[s->ar[4]], s->ar[5], s->data[s->ar[5]], s->insn_count);
            aw++;
        }
    }
    /* MTTCG lock: see data_read above. */
    qemu_mutex_lock(&calypso_pcb_daram_lock);
    data_write_locked(s, addr, val);
    qemu_mutex_unlock(&calypso_pcb_daram_lock);
}

/* FLOWTRACE: chronological R/W log of [0x2800,0x3000) into
 * /tmp/calypso_flow.txt, with a line budget in CALYPSO_FLOWTRACE. */
FILE *g_flow_f = NULL;
long  g_flow_budget = -2;
int   g_flow_armed = 0;
static void flow_log(const char *rw, uint16_t addr, uint16_t val, uint16_t pc, unsigned insn)
{
    if (g_flow_budget == -2) {
        const char *e = calypso_getenv("CALYPSO_FLOWTRACE");
        g_flow_budget = (e && *e) ? atol(e) : -1;
        if (g_flow_budget > 0) {
            g_flow_f = fopen("/tmp/calypso_flow.txt", "w");
            fprintf(stderr, "[c54x] FLOWTRACE armed budget=%ld -> /tmp/calypso_flow.txt\n", g_flow_budget);
        }
    }
    if (g_flow_budget <= 0 || !g_flow_f || !g_flow_armed) return;
    if (addr < 0x2800 || addr >= 0x3000) return;
    fprintf(g_flow_f, "%s %04x %04x pc=%04x insn=%u\n", rw, addr, val, pc, insn);
    if (--g_flow_budget == 0) { fflush(g_flow_f); fclose(g_flow_f); g_flow_f = NULL;
        fprintf(stderr, "[c54x] FLOWTRACE done -> /tmp/calypso_flow.txt\n"); }
}


/* WMAP: aggregated map of the writers of a data[] range. An aggregate, not a
 * stream: no line cap, so no window can be missed by truncation. Periodic output
 * gives PC, count, distinct values, min/max. */
struct c54x_g_wmap_s g_wmap[WMAP_PCS];
int      g_wmap_n;
uint32_t g_wmap_tot;
int      g_wmap_on = -1;
uint16_t g_wmap_lo, g_wmap_hi, g_wmap_lo2, g_wmap_hi2;

static void wmap_dump(void)
{
    fprintf(stderr, "[c54x] WMAP ranges 0x%04x..0x%04x + 0x%04x..0x%04x  writes=%u  writers=%d%s\n",
            g_wmap_lo, g_wmap_hi, g_wmap_lo2, g_wmap_hi2, g_wmap_tot, g_wmap_n,
            g_wmap_n >= WMAP_PCS ? "  *** TABLE SATURATED, writers missing ***" : "");
    for (int i = 0; i < g_wmap_n; i++) {
        fprintf(stderr, "[c54x] WMAP   PC=0x%04x n=%-7u @0x%04x(n=%u) distinct=%s%d  min=0x%04x max=0x%04x  ex:",
                g_wmap[i].pc, g_wmap[i].n, g_wmap[i].addr0, g_wmap[i].n0,
                g_wmap[i].nv >= 8 ? ">=" : "", g_wmap[i].nv,
                g_wmap[i].mn, g_wmap[i].mx);
        for (int k = 0; k < g_wmap[i].nv && k < 8; k++)
            fprintf(stderr, " %04x", g_wmap[i].v[k]);
        fprintf(stderr, "%s\n", g_wmap[i].n0 < 2 ? "   <= (too few samples)"
                : g_wmap[i].nv == 1 ? "   <= CONSTANT over time"
                                    : "   <= VARIES over time = CARRIES THE DATA");
    }
}

/* Heartbeat: proves the probe is alive even at zero writes. Called on every
 * write outside the range; prints once per 5e6 global writes, repeating the
 * total INSIDE the range (0 there is a real zero). */
static void wmap_heartbeat(void)
{
    static uint64_t k;
    if (!g_wmap_on) return;
    if (++k % 5000000ULL) return;
    fprintf(stderr, "[c54x] WMAP heartbeat: writes DSP=%llu, in ranges=%u"
            " (0 = the range is never written by a DSP instruction)\n",
            (unsigned long long)k, g_wmap_tot);
}

static void wmap_note(uint16_t addr, uint16_t val, uint16_t pc)
{
    if (g_wmap_on < 0) {
        const char *e = calypso_getenv("CALYPSO_WMAP");
        g_wmap_on = (e && atoi(e) > 0) ? 1 : 0;
        const char *lo = calypso_getenv("CALYPSO_WMAP_LO"), *hi = calypso_getenv("CALYPSO_WMAP_HI");
        g_wmap_lo = lo ? (uint16_t)strtoul(lo, NULL, 0) : 0x2c00;
        g_wmap_hi = hi ? (uint16_t)strtoul(hi, NULL, 0) : 0x2c1f;
        const char *lo2 = calypso_getenv("CALYPSO_WMAP_LO2"), *hi2 = calypso_getenv("CALYPSO_WMAP_HI2");
        g_wmap_lo2 = lo2 ? (uint16_t)strtoul(lo2, NULL, 0) : 0xffff;
        g_wmap_hi2 = hi2 ? (uint16_t)strtoul(hi2, NULL, 0) : 0x0000;
        if (g_wmap_on)
            fprintf(stderr, "[c54x] WMAP armed 0x%04x..0x%04x\n", g_wmap_lo, g_wmap_hi);
    }
    if (!g_wmap_on) return;
    if (!((addr >= g_wmap_lo  && addr <= g_wmap_hi) ||
          (addr >= g_wmap_lo2 && addr <= g_wmap_hi2))) { wmap_heartbeat(); return; }

    int i;
    for (i = 0; i < g_wmap_n; i++) if (g_wmap[i].pc == pc) break;
    if (i == g_wmap_n) {
        if (g_wmap_n >= WMAP_PCS) return;
        g_wmap_n++;
        g_wmap[i].pc = pc; g_wmap[i].n = 0; g_wmap[i].nv = 0;
        g_wmap[i].mn = 0xffff; g_wmap[i].mx = 0;
        g_wmap[i].addr0 = addr; g_wmap[i].n0 = 0;   /* fixed witness cell */
    }
    g_wmap[i].n++;
    if (val < g_wmap[i].mn) g_wmap[i].mn = val;
    if (val > g_wmap[i].mx) g_wmap[i].mx = val;
    /* The signal criterion is variation over TIME at a FIXED address. */
    if (addr != g_wmap[i].addr0) return;
    g_wmap[i].n0++;
    if (g_wmap[i].nv < 8) {
        int seen = 0;
        for (int k = 0; k < g_wmap[i].nv; k++) if (g_wmap[i].v[k] == val) { seen = 1; break; }
        if (!seen) g_wmap[i].v[g_wmap[i].nv++] = val;
    }
    /* Low threshold plus a periodic tick, so that ABSENCE is measurable. */
    if (++g_wmap_tot % WMAP_TICK == 0) wmap_dump();
}


/* DEMODIO: per-access trace of the demod loop (PC range + insn threshold). */
int      g_dio_on = -1;
uint64_t g_dio_after;
unsigned g_dio_n;
uint16_t g_dio_pclo, g_dio_pchi;

static void dio_init(void)
{
    const char *e = calypso_getenv("CALYPSO_DEMODIO");
    g_dio_on = (e && atoi(e) > 0) ? 1 : 0;
    const char *a = calypso_getenv("CALYPSO_DEMODIO_AFTER");
    g_dio_after = a && *a ? strtoull(a, NULL, 0) : 40000000ULL;
    const char *lo = calypso_getenv("CALYPSO_DEMODIO_PCLO"), *hi = calypso_getenv("CALYPSO_DEMODIO_PCHI");
    g_dio_pclo = lo ? (uint16_t)strtoul(lo, NULL, 0) : 0x9f95;
    g_dio_pchi = hi ? (uint16_t)strtoul(hi, NULL, 0) : 0x9fe2;
    if (g_dio_on)
        fprintf(stderr, "[c54x] DEMODIO armed PC 0x%04x..0x%04x after insn=%llu\n",
                g_dio_pclo, g_dio_pchi, (unsigned long long)g_dio_after);
}

static void dio_note(C54xState *s, const char *rw, uint16_t addr, uint16_t val)
{
    if (g_dio_on < 0) dio_init();
    if (!g_dio_on) return;
    if (s->pc < g_dio_pclo || s->pc > g_dio_pchi) return;
    if (s->insn_count < g_dio_after) return;
    if (g_dio_n >= 160) return;
    int64_t a = (s->a & 0x8000000000LL) ? (int64_t)(s->a | ~0xFFFFFFFFFFLL) : (int64_t)s->a;
    int64_t b = (s->b & 0x8000000000LL) ? (int64_t)(s->b | ~0xFFFFFFFFFFLL) : (int64_t)s->b;
    /* ASM and raw ST1 are printed because the loop at 0x9fab-0x9fb8 builds the
     * correlator reference into 0x2a00+ with
     *     0x9fb5  ld  *AR6-0%, TS, A     (A = table(+-1) << T, T in [16,31])
     *     0x9fb6  sfta A, +8
     *     0x9fb7  sfta A, -8             (the two cancel out)
     *     0x9fb8  sth *AR4+, A, ASM      (0x8694 = the ASM variant)
     * and it only ever writes 0x0000 / 0xffff, i.e. {0, -1} instead of {+K, -K}:
     * a reference with |DC|/rms ~ 0.7, matching the 0.60 measured on
     * daram_2a00.cfile, which is why no correlation peaks. The high word of
     * (A >> |ASM|) is 0 for any magnitude below 2^16 but 0xffff for any negative
     * value (sign extension), so the asymmetry depends entirely on ASM and T. T
     * was already printed; ASM must be measured HERE, since an ASM read at
     * another PC belongs to another window. */
    int _asm = s->st1 & 0x1F; if (_asm & 0x10) _asm |= ~0x1F;
    fprintf(stderr, "[c54x] DEMODIO %s PC=0x%04x op=0x%04x addr=0x%04x val=0x%04x "
            "A=%lld B=%lld T=0x%04x ASM=%d ST1=0x%04x AR2=%04x AR3=%04x AR4=%04x AR5=%04x insn=%u\n",
            rw, s->pc, prog_fetch(s, s->pc), addr, val, (long long)a, (long long)b,
            s->t, _asm, s->st1, s->ar[2], s->ar[3], s->ar[4], s->ar[5], s->insn_count);
    g_dio_n++;
}

static void data_write_locked(C54xState *s, uint16_t addr, uint16_t val)
{
    /* [2026-09-19] A_SCH-WR2: the twin probe in data_write() never fired on
     * a_sch while its ANGLE-WR neighbour did, so these writes take the OTHER
     * path. Here the ADDRESS is the function's own argument, so the attribution
     * is exact -- unlike a before/after snapshot per instruction, which the ARM
     * writing the same shared mapping from another process can fool. */
    /* [2026-09-19] TOA-LAW: the firmware wants a ToA of 23 and never sees it;
     * the measured values form a ladder of 48 (48, 96, 144, 192...). The ROM
     * stores a_sync[TOA] at 0x795a and the stored word equals B, with T holding
     * the constant 48 loaded at 0x7953. Capture B, T and the pointers on every
     * such store to get the law instead of guessing it. */
    /* ANGLE-LAW: same treatment as the TOA, which has TWO producers separated
     * by AR2 (0x0cce = a grid, anything else = a real measurement). The angle is
     * written by the ROM at 0x798b; if it also has two populations, one of them
     * may measure correctly while the wrong one is consumed. */
    /* BUF-0cce: the TOA (grid of 48) and the angle (uncorrelated noise) are
     * BOTH degraded when AR2=0x0cce, i.e. what the correlator reads there does
     * not carry the signal. Direct test -- the FCCH is a pure tone, so at
     * 1 sample/symbol it rotates by +pi/2 per sample with a coherence ~1.
     * Coherence and dphi are measured ON THE BUFFER CONTENT at the moment the
     * FB task returns its result. */
    /* Pure write probes BUF-0cce, ANGLE-LAW: behind the C54X_SONDES switch. */
       /* C54X_SONDES: BUF-0cce, ANGLE-LAW */
    if (addr == 0x08fa) {
        static unsigned nt;
        /* Two TOA producers come out of the SAME instruction 0x795a, separated
         * by AR2: 0x0cce gives 100% multiples of 48 (a grid, not a measurement),
         * any other pointer gives fine values. The origin is flagged to know
         * which one the SB task consumes. */
        if (s->pc == 0x795a) {
            g_toa_grille = (s->ar[2] == 0x0cce);
            g_toa_valeur = (int)(int16_t)val;
            g_toa_seq++;
        }
        /* The seam. A TOA falling 100% on a multiple of 48 samples = 96 words
         * = one DMA page means the buffer carries a discontinuity at every page
         * boundary. The words on both sides of the boundaries (96 and 192) of
         * buffer 0x0cce are printed: on a continuous GMSK burst, |IQ| is almost
         * constant and nothing should jump there. */
        /* g_toa_* above feeds the bridge (pont.c): stays active. COUTURE and
         * TOA-LAW are pure probes. */
           /* C54X_SONDES: COUTURE, TOA-LAW */
    }
    /* A_SERV-WR: read_sb_result (prim_fbsb.c:148) reads
     * dsp_api.db_r->a_serv_demod[], i.e. the R PAGE at words 8..11 =
     * 0x0830..0x0833 (page 0) and 0x0844..0x0847 (page 1) -- NOT the NDB
     * a_sync_demod 0x08fa..0x08fd that read_fb_result reads. If nobody writes
     * those cells, the SB reads dead data: st->snr stays zero, the test
     * `snr > AFC_SNR_THRESHOLD` always fails and ALL the AFC measurements are
     * flagged invalid -- the sliding average then never emits. */
    /* SRC-3fa4: the four SB results come out of four work cells, read by the
     * ROM at 0xb1e7..0xb1f5:
     *   0x3fa4 -> TOA    0x3fa5 -> PM    0x3fa7 -> ANGLE    0x3fa6 -> SNR
     * The AFC needs the SNR to exceed AFC_SNR_THRESHOLD=2560 for 8 valid
     * measurements per window of 40. The probe traces who writes 0x3fa6, and
     * with what. */
    /* SNR-BINAIRE: the published SNR is either 16384 (0x4000, the "good
     * signal" constant the ROM also sets at 0x798d) or a one- or two-digit
     * value -- nothing in between. To tell a good burst from a bad one, the
     * coherence of buffer 0x0cce is measured AT WRITE TIME, together with the
     * multiframe phase: an FCCH (fn%51 in {0,10,20,30,40}) is a pure tone,
     * coherence ~1 and dphi=+pi/2 at 1 sample/symbol. */
    /* DECALAGE: the SNR verdict is NOT correlated with the buffer content;
     * when a real FCCH is there the DSP sees it perfectly (coherence 0.999,
     * dphi +1.565 for +1.571 theoretical), so the signal and the estimator are
     * fine and it is the INSTANT of the evaluation that is shifted relative to
     * the deposit. Each evaluation is paired with the last DMA deposit and the
     * frames separating them are counted. */
    /* CRC-CELL: the SB status is formed at 0x98b3/0x98b4 -- A takes 0x8000
     * (B_BLUD alone) then 0x8100, instruction 0x98b4 having 0x2bf8 and 0x0c08
     * as operands. If data[0x0c08] carries 0x0100, it is the CRC verdict cell,
     * and its writer is the decoder itself. */
    /* Pure probes CRC-CELL .. DISPTAB-WR (including dio_note, wmap_note,
     * flow_log): behind the switch. */
       /* C54X_SONDES : CRC-CELL .. DISPTAB-WR */
    {
        /* @BEQUILLE - DEMOD_NOCLOBBER  (CALYPSO_DEMOD_NOCLOBBER, default OFF)
         *   masque  : the emulated demod stage (PC 0x9fb8 = I, 0x9fe2 = Q) fills
         *             the correlator input buffer [0x2a00,0x2b28) with constant
         *             pairs (0000,52ed) and overwrites the real FCCH laid down
         *             by feed_iq; the real branch is a demod that consumes the
         *             RX I/Q instead of producing constants. Here the write is
         *             DROPPED (return) instead of the producer being fixed.
         *   retirer : as soon as the demod stage 0x9f95-0x9fe2 reads a real I/Q
         *             source, or FB_IQ_OWNS=1 makes feed_iq the sole owner of
         *             0x2a00.
         */
        static int _nc = -1;
        if (_nc < 0) { const char *e = calypso_getenv("CALYPSO_DEMOD_NOCLOBBER"); _nc = (e && atoi(e) > 0) ? 1 : 0; }
        if (_nc && addr >= 0x2a00 && addr < 0x2b28 &&
            (s->pc == 0x9fb8 || s->pc == 0x9fe2)) {
            static unsigned _ncn = 0;
            if (_ncn++ < 8)
                fprintf(stderr, "[c54x] DEMOD-NOCLOBBER skip PC=0x%04x data[0x%04x] <- 0x%04x "
                        "(demod write ignored; the feed comes from rx_burst unless FB_IQ_OWNS=1)\n", s->pc, addr, val);
            return;
        }
    }
    /* [2026-09-23] Sondes pures B4 .. WATCH-VEC : derriere l'interrupteur. */
       /* C54X_SONDES : B4 .. WATCH-VEC */

    /* The DROM LUT column is read-only (SPRU172C: with PMST.DROM=1 the DSP ROM
     * in data space is read-only).
     *
     * The dispatcher reads a per-task LUT at data[(DP<<7)|0x07] = 0x9187, 0x9207,
     * 0x9287... (always offset 0x07, DP = task number). A walking `STH B,*AR2+`
     * in the RPTB body [0x815E..0x8176] corrupted 0x9207 (0xff72 -> 0xf6b7), so
     * CALAD-A became 0x70c3 - the CALA-A opcode itself in PROM0 - instead of the
     * MAC routine 0x8239. Each self-call pushed one word until SP reached MMR_SP
     * (0x0018) and the push aliased SP itself.
     *
     * Only the offset-0x07 column is protected. A whole-DROM guard breaks the
     * firmware scratch at other offsets (0x00/0x42/0x60...), which then reads
     * back stale and wedges the DSP at 0xebf0.
     *
     * The guard is deliberately NOT conditioned on PMST.DROM: on a 459M-insn run
     * PMST=0x70c4 appeared 149 times - PMST (MMR 0x1D) itself clobbered by the
     * self-CALA at 0x70c3 - which cleared DROM (bit 0x08) and disabled the guard,
     * re-corrupting the LUT: a self-sustaining loop (148838 self-CALAs). The
     * firmware never legitimately runs with DROM=0 (legitimate PMST is
     * 0xffa8/0xffb8, DROM=1 in both). Drops silently, like silicon. */
    if (addr >= 0x9000 && addr <= 0xDFFF && (addr & 0x7F) == 0x07) {
        static unsigned drom_w_attempts = 0;
        if (drom_w_attempts++ < 40) {
        }
        return;
    }

    /* Pure probes FBDB, COEFFS-WR: behind the switch. The INVARIANT that
     * follows stays active (it can report/stop). */
       /* C54X_SONDES : FBDB, COEFFS-WR */
    /* INVARIANT (gate CALYPSO_INVARIANTS, default off): correlator pointers.
     * AR4 (write pointer) must take more than 2 distinct values, otherwise it is
     * a 2-word loop. AR5 (I/Q read pointer) must stay inside the buffer
     * [0x2a00..0x2b27], otherwise the correlator reads outside it and the kernel
     * at 0xa076 is never reached. */
    if (addr >= 0x2bc0 && addr <= 0x2bff) {
        static uint32_t pw;
        static uint16_t ar4_seen[8];
        static int ar4_n;
        uint16_t a4 = s->ar[4], a5 = s->ar[5];
        if (ar4_n < 8) {
            int f = 0;
            for (int i = 0; i < ar4_n; i++) { if (ar4_seen[i] == a4) { f = 1; break; } }
            if (!f) ar4_seen[ar4_n++] = a4;
        }
        if (++pw == 2000) {
            calypso_invariant("correlator_ar4_sweeps", ar4_n > 2,
                              "AR4 (write ptr): %d distinct value(s) over %u writes",
                              ar4_n, pw);
        }
        calypso_invariant("correlator_ar5_in_iq_buffer",
                          a5 >= 0x2a00 && a5 <= 0x2b27,
                          "AR5 (read ptr I/Q) = 0x%04x OUTSIDE buffer [0x2a00..0x2b27]", a5);
    }
    /* [2026-09-23] Sondes pures A_CD-WR .. DARAM[0x40..0x90] : derriere
     * l'interrupteur. */
       /* C54X_SONDES : A_CD-WR .. DARAM[0x40..0x90] */
    /* Timer registers (0x0024-0x0026) - before MMR check */
    if (addr == TCR_ADDR) {
        /* TRB: write 1 -> reload TIM from PRD, PSC from TDDR */
        if (val & TCR_TRB) {
            s->data[TIM_ADDR] = s->data[PRD_ADDR];
            s->timer_psc = val & TCR_TDDR_MASK;
        }
        /* Store TCR without TRB (TRB is write-only, always reads 0) */
        s->data[TCR_ADDR] = val & ~TCR_TRB;
        return;
    }
    if (addr == TIM_ADDR) { s->data[TIM_ADDR] = val; return; }
    if (addr == PRD_ADDR) { s->data[PRD_ADDR] = val; return; }

    /* MMR region */
    if (addr < 0x20) {
        /* === BOOT-MMR-WR probe : reach+effect test for boot init STMs ===
         * The DSP boot is supposed to STM #imm into SP, IMR, AR0..7, BK,
         * BRC, PMST shortly after the jump from 0xb418->0x76f8. Observed
         * runtime says SP/IMR/AR4/AR5 never receive their init values, so
         * either (a) PC never reaches the STM, or (b) the STM handler writes
         * to the wrong target. This probe answers BOTH : every write to
         * MMR 0..0x1E during boot phase is logged with PC + opcode + delta,
         * so we can see what got written, when, by what instruction. */
        if (s->insn_count <= 300000) {
            static unsigned bmw_log;
            const unsigned LIMIT = 800;
            if (bmw_log < LIMIT) {
                static const char *names[0x20] = {
                    "IMR","IFR","??02","??03","??04","??05","ST0","ST1",
                    "AL","AH","AG","BL","BH","BG","T","TRN",
                    "AR0","AR1","AR2","AR3","AR4","AR5","AR6","AR7",
                    "SP","BK","BRC","RSA","REA","PMST","XPC","??1F",
                };
                uint16_t old_val = (addr == MMR_IMR) ? s->imr
                                 : (addr == MMR_IFR) ? s->ifr
                                 : (addr == MMR_SP)  ? s->sp
                                 : (addr >= MMR_AR0 && addr <= MMR_AR7) ? s->ar[addr - MMR_AR0]
                                 : s->data[addr];
                fprintf(stderr,
                        "[c54x] BOOT-MMR-WR #%u insn=%u PC=%04x op=%04x "
                        "MMR[%02x %s] %04x → %04x\n",
                        bmw_log, s->insn_count, s->pc, s->prog[s->pc],
                        (unsigned)addr, names[addr],
                        old_val, val);
                bmw_log++;
                if (bmw_log == LIMIT) {
                    fprintf(stderr,
                            "[c54x] BOOT-MMR-WR log capped at %u\n", LIMIT);
                }
            }
        }
        switch (addr) {
        case MMR_IMR:
            /* IMR-ARM (read-only, cap 80): full history of IMR writes
             * (old -> new) with bit12 = vec28 (scheduler), bit3 = vec19,
             * bit5 = vec21. Measured IMR=0x52fd (bit12 set) cleared by 0xb37e,
             * so this names who writes 0x52fd and whether a re-arm follows. */
            if ((uint16_t)val != s->imr) {
                static unsigned ia = 0;
                if (ia++ < 80)
                    fprintf(stderr, "[c54x] IMR-ARM 0x%04x -> 0x%04x (b12/vec28=%d "
                            "b3/vec19=%d b5/vec21=%d) PC=0x%04x op=0x%04x insn=%u\n",
                            s->imr, (uint16_t)val,
                            !!(val&(1<<12)), !!(val&(1<<3)), !!(val&(1<<5)),
                            s->pc, s->prog[s->pc], s->insn_count);
            }
            if (val != s->imr) {
                static unsigned imr_log = 0;
                /* Always log transitions TO zero (mask-everything) - that
                 * is the cascade root suspected in 2026-05-08 v2 diag :
                 * IMR=0 -> INT3 IFR pending forever -> RPTB at 0xe9ac never
                 * exits. We need the PC + opcode of every IMR=0 write,
                 * uncapped, so we can identify the buggy code path. */
                bool to_zero = (val == 0);
                if (imr_log++ < 50 || to_zero) {
                }
            }
            {
                /* The IMR bit9 toggle (0xddf9 ANDM / 0xde84 ORM) is driven by
                 * the TPU - dynamic masking per burst window - and must not be
                 * pinned statically: IMR stays whatever the firmware and TPU
                 * write. The only re-arm kept is the dynamic bit5/BRINT0 fix
                 * (KEEP-IMR in calypso_c54x.c), which restores bit5 only when it
                 * drops. */
            }
            /* [imr0] (stdout, 40 lines; the [c54x] traces of stderr are filtered by verbosite.c):
             * an IMR=0000 followed by IDLE leaves the DSP asleep forever. Logged: who zeroes the
             * IMR, from where, with which return stack. */
            /* [imrW]: ALL the IMR writes after boot (60 lines), with DP and the words of the DP
             * page that routine 1:e4d1 (IMR save / restore) reads and writes. */
            if (s->insn_count > 1000000 && (uint16_t)val != s->imr) {
                static unsigned nw;
                if (nw++ < 60) {
                    uint16_t dpb = (uint16_t)((s->st0 & 0x1ff) << 7);
                    printf("  [imrW] IMR 0x%04x -> 0x%04x PC=%u:0x%04x op=0x%04x DP=0x%03x d[+05]=%04x d[+12]=%04x "
                           "d[+30]=%04x d[+50]=%04x A=%010llx B=%010llx AR2=%04x insn=%u\n",
                           s->imr, (uint16_t)val, s->xpc, s->pc, s->prog[s->pc], s->st0 & 0x1ff,
                           s->data[(uint16_t)(dpb | 0x05)], s->data[(uint16_t)(dpb | 0x12)],
                           s->data[(uint16_t)(dpb | 0x30)], s->data[(uint16_t)(dpb | 0x50)],
                           (unsigned long long)(s->a & 0xFFFFFFFFFFULL), (unsigned long long)(s->b & 0xFFFFFFFFFFULL),
                           s->ar[2], s->insn_count);
                }
            }
            /* IMR GUARD OF THE FR CODEC. Right after an uplink FACCH, the PDROM FR encoder (called
             * at 0xe3fc, return 0xe3fe) can write A through "STL A,*AR3+%" (0xe7ad, op 0x81d3) with
             * AR3 ~ 0: IMR 0x7012 -> 0, all DSP interrupts masked, voice port stopped (rint 0),
             * 27 ms frames, then ">!PM 202" in a loop and the cell lost. The codec never writes
             * the IMR: that is a corrupted pointer (AR3 traced below). The write is ignored if it
             * comes from the codec PDROM (0xe000..0xefff, XPC 0). CALYPSO_C54X_GARDE_IMR=0 lets
             * it through. */
            {
                static int garde = -1;
                if (garde < 0) garde = calypso_gate("CALYPSO_C54X_GARDE_IMR", 1);
                if (garde && s->xpc == 0 && s->pc >= 0xe000 && s->pc <= 0xefff && s->insn_count > 1000000) {
                    static unsigned ng;
                    if (ng++ < 40)
                        printf("  [garde-imr] IMR 0x%04x -> 0x%04x IGNORED (codec PDROM pc=0x%04x op=0x%04x AR3=%04x BK=%04x insn=%u) [%u]\n",
                               s->imr, (uint16_t)val, s->pc, s->prog[s->pc], s->ar[3], s->bk, s->insn_count, ng);
                    return;
                }
            }
            if (val == 0 && s->imr != 0) {
                static unsigned n0;
                if (n0++ < 40)
                    printf("  [imr0] IMR 0x%04x -> 0 PC=0x%04x op=0x%04x XPC=%d SP=0x%04x ret=%04x %04x %04x %04x "
                           "AR0..3=%04x %04x %04x %04x A=%010llx B=%010llx insn=%u\n",
                           s->imr, s->pc, s->prog[s->pc], s->xpc, s->sp,
                           s->data[s->sp], s->data[(uint16_t)(s->sp + 1)], s->data[(uint16_t)(s->sp + 2)],
                           s->data[(uint16_t)(s->sp + 3)], s->ar[0], s->ar[1], s->ar[2], s->ar[3],
                           (unsigned long long)(s->a & 0xFFFFFFFFFFULL), (unsigned long long)(s->b & 0xFFFFFFFFFFULL),
                           s->insn_count);
                if (n0 <= 6 && s->insn_count > 1000000) {   /* hors boot : le chemin qui y mene */
                    extern void c54x_anneau_vider_stdout(const char *etiquette, unsigned n_max);
                    c54x_anneau_vider_stdout("imr0-chemin", 512);
                }
            }
            s->imr = val; return;
        case MMR_IFR: {
            /* IFR-CLEAR-W (unconditional, capped): does the go-live code write
             * IFR directly (write-1-to-clear) on bit5 (BRINT0) / bit12 (frame)
             * without ever dispatching - a software acknowledge that throws the
             * pending interrupt away instead of servicing it? */
            static unsigned _ifrw = 0;
            if ((val & 0x1020) && _ifrw < 100) {
                _ifrw++;
                fprintf(stderr, "[c54x] IFR-CLEAR-W #%u val=0x%04x (clears bit5=%d bit12=%d) "
                        "ifr_before=0x%04x -> after=0x%04x PC=0x%04x insn=%u\n",
                        _ifrw, val, !!(val & 0x20), !!(val & 0x1000),
                        s->ifr, (uint16_t)(s->ifr & ~val), s->pc, s->insn_count);
            }
            {   /* IFR-CLEAR-WHO: reports the pending interrupts this clear loses. */
                uint16_t _av = s->ifr;
                s->ifr &= (uint16_t)~val;
                uint16_t _pd = (uint16_t)(_av & ~s->ifr & s->imr);
                if (_pd) { static unsigned _n = 0;
                    if (_n++ < 40 || (_n % 5000) == 0)
                        fprintf(stderr, "[c54x] IFR-CLEAR-WHO #%u site=mmio-write "
                                "lost=0x%04x IFR 0x%04x->0x%04x IMR=0x%04x "
                                "INTM=%d PC=0x%04x insn=%u\\n", _n, _pd, _av,
                                s->ifr, s->imr, (s->st1 & ST1_INTM) ? 1 : 0,
                                s->pc, s->insn_count);
                }
            }
            return;
        }
        case MMR_ST0:  s->st0 = val;
            /* Whole-ST0 restore (POPM ST0 / STLM): the non-LDP path that
             * changes DP. This is where DP becomes 0x087. */
            g_last_st0w_pc = s->pc; g_last_st0w_val = val;
            g_last_st0w_op = prog_fetch(s, s->pc); g_last_st0w_xpc = s->xpc;
            g_last_st0w_prev = g_prev_pc;
            st0_ring_rec(s, val, 'p'); /* pop/write ST0 */
            return;
        case MMR_ST1:  s->st1 = val; return;
        case MMR_AL:   s->a = (s->a & ~0xFFFF) | val; return;
        case MMR_AH:   s->a = (s->a & ~((int64_t)0xFFFF << 16)) | ((int64_t)val << 16); return;
        case MMR_AG:   s->a = (s->a & 0xFFFFFFFF) | ((int64_t)(val & 0xFF) << 32); return;
        case MMR_BL:   s->b = (s->b & ~0xFFFF) | val; return;
        case MMR_BH:   s->b = (s->b & ~((int64_t)0xFFFF << 16)) | ((int64_t)val << 16); return;
        case MMR_BG:   s->b = (s->b & 0xFFFFFFFF) | ((int64_t)(val & 0xFF) << 32); return;
        case MMR_T:    s->t = val; return;
        case MMR_TRN:  s->trn = val; return;
        case MMR_AR0: case MMR_AR1: case MMR_AR2: case MMR_AR3:
        case MMR_AR4: case MMR_AR5: case MMR_AR6: case MMR_AR7:
            ar_write_track(s, addr - MMR_AR0, val);  /* unified probe AR0..AR7 */
            s->ar[addr - MMR_AR0] = val; return;
        case MMR_SP:
            if (val >= 0x0800 && val < 0x0900) {
                return;
            }
            /* SP GUARD OF THE CODEC. PDROM 0xf15c `st #0x001f, *(0x18)` in DIRECT addressing with
             * DP=0 gives SP=0x001f (and 0xf152 `st #0x20, *(0x16)` -> AR6): DSP gone to 0x00c0
             * forever, 28 ms frames, sync lost. Those ST target a page of codec variables: DP is
             * what is wrong (DP traced here). A stack below 0x0060 (MMR, scratch) makes no sense:
             * the write is ignored when it comes from the PDROM (0xe000..0xffff, XPC 0).
             * CALYPSO_C54X_GARDE_SP=0 disables. */
            {
                static int garde_sp = -1;
                if (garde_sp < 0) garde_sp = calypso_gate("CALYPSO_C54X_GARDE_SP", 1);
                if (garde_sp && val < 0x0060 && s->xpc == 0 && s->pc >= 0xe000 && s->insn_count > 1000000) {
                    static unsigned ngs;
                    if (ngs++ < 40)
                        printf("  [garde-sp] SP 0x%04x -> 0x%04x IGNORED (PDROM pc=0x%04x op=0x%04x DP=0x%03x AR6=%04x insn=%u) [%u]\n",
                               s->sp, val, s->pc, s->prog[s->pc], s->st0 & 0x1ff, s->ar[6], s->insn_count, ngs);
                    return;
                }
            }
            sp_abs_track(s, val, 0);  /* site 0: MMR_SP via STL/STM/STLM */
            s->sp = val;
            return;
        case MMR_BK:
            /* Who writes BK? BK=0 breaks circular addressing and sends AR2
             * running away (0xfa98/0xf17c); this names the writer and the value. */
            {
                static uint32_t bkw_n = 0;
                if (bkw_n < 40) {
                    fprintf(stderr, "[c54x] BK-WR (MMR) 0x%04x→0x%04x PC=0x%04x op=0x%04x "
                            "%s insn=%u\n", s->bk, val, s->pc, prog_fetch(s, s->pc),
                            (val == 0) ? "<<< BK=0 (breaks circular!)" : "", s->insn_count);
                    bkw_n++;
                }
            }
            s->bk = val; return;
        case MMR_BRC:  s->brc = val; return;
        case MMR_RSA:  s->rsa = val; return;
        case MMR_REA:  s->rea = val; return;
        case MMR_PMST:
            {
                /* PMST-WR (read-only, ungated): separates "relocated IPTR 0x140
                 * lost" from "never emitted". First 300 writes, plus always when
                 * IPTR is 0x140. */
                {
                    static unsigned pmst_n = 0;
                    uint16_t niptr = (val >> PMST_IPTR_SHIFT) & 0x1FF;
                    if (pmst_n < 300 || niptr == 0x140) {
                        pmst_n++;
                        fprintf(stderr, "[c54x] PMST-WR #%u val=0x%04x IPTR=0x%03x PC=0x%04x insn=%u%s\n",
                                pmst_n, val, niptr, s->pc, s->insn_count,
                                niptr == 0x140 ? "  <<< IPTR=0x140 EMITTED" : "");
                    }
                }
                static unsigned pmst_wr_attempts = 0;
                if (pmst_wr_attempts++ < 100)
                    C54_LOG("PMST WR attempt #%u: val=0x%04x cur=0x%04x PC=0x%04x insn=%u",
                            pmst_wr_attempts, val, s->pmst, s->pc, s->insn_count);
            }
            if (val != s->pmst) {
                uint16_t old_iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
                uint16_t new_iptr = (val >> PMST_IPTR_SHIFT) & 0x1FF;
                {
                    static unsigned pmst_log = 0;
                    if (pmst_log++ < 100)
                        C54_LOG("PMST change 0x%04x → 0x%04x (IPTR=0x%03x→0x%03x OVLY=%d) PC=0x%04x SP=0x%04x insn=%u #%u/100",
                                s->pmst, val, old_iptr, new_iptr, !!(val & PMST_OVLY), s->pc, s->sp, s->insn_count, pmst_log);
                }

                static uint16_t last_dumped_iptr = 0xFFFF;
                static unsigned vecdump_count = 0;
                /* Cap at 8 dumps total - firmware may oscillate between 2-3
                 * IPTR values thousands of times during a session, and each
                 * dump emits 32 fprintf lines. Without cap : 250k+ log lines
                 * = saturates host I/O = bridge stops emitting CLK INDs =
                 * BTS shutdown "No more clock from transceiver". */
                if (new_iptr != last_dumped_iptr && vecdump_count < 8) {
                    vecdump_count++;
                    last_dumped_iptr = new_iptr;
                    uint32_t base = (uint32_t)new_iptr << 7;
                    uint16_t saved_pmst = s->pmst;
                    s->pmst = val;
                    C54_LOG("VECDUMP IPTR=0x%03x base=0x%04x (32 vectors) #%u/8:",
                            new_iptr, (uint16_t)base, vecdump_count);
                    for (int vec = 0; vec < 32; vec++) {
                        uint32_t a = base + vec * 4;
                        uint16_t w0 = prog_read(s, a + 0);
                        uint16_t w1 = prog_read(s, a + 1);
                        uint16_t w2 = prog_read(s, a + 2);
                        uint16_t w3 = prog_read(s, a + 3);
                        fprintf(stderr,
                                "[c54x] vec %2d @ 0x%04x : %04x %04x %04x %04x\n",
                                vec, (uint16_t)a, w0, w1, w2, w3);
                    }
                    s->pmst = saved_pmst;
                }
            }
            s->pmst = val; return;
        case MMR_XPC:
            {
                static int xpc_log = 0;
                if (xpc_log++ < 50)
                    C54_LOG("MMR_XPC WR val=0x%04x (was %d) PC=0x%04x SP=0x%04x insn=%u",
                            val, s->xpc, s->pc, s->sp, s->insn_count);
            }
            s->xpc = val & 3;
            return;
        default: return;
        }
    }

    /* DMA controller (calypso_dma.c): intercepts before the older decoding below
     * and returns true when it has handled the write. Off by default
     * (CALYPSO_DMA), in which case it returns false and nothing changes.
     * Warning: the two decodings disagree on the mapping - SPRU131 puts DMPREC at
     * 0x54, the older code puts DMSA there. See calypso_dma.h. */
    if (calypso_dma_mmr_write(s, addr, val)) {
        return;
    }

    /* DMA sub-register bank (C54x DMA controller).
     * DMSA (0x0054): sets the sub-register address.
     * DMSDI (0x0055): writes sub-register data, auto-increments DMSA.
     * DMSDN (0x0057): writes sub-register data, no auto-increment.
     * DMA channel 0 sub-registers (BSP receive DMA):
     *   sub 0x00=DMSRC0, 0x01=DMDST0, 0x02=DMCTR0, 0x03=DMMCR0 */
    if (addr == 0x0054) {
        s->dma_subaddr = val;
        s->data[0x0054] = val;
        return;
    }
    if (addr == 0x0055 || addr == 0x0057) {
        uint16_t sa = s->dma_subaddr;
        if (sa < 24) {  /* 6 channels x 4 regs */
            s->dma_subregs[sa] = val;
            int ch = sa / 4;
            int reg = sa % 4;
            static const char *rnames[] = {"SRC","DST","CTR","MCR"};
            C54_LOG("DMA ch%d %s = 0x%04x (sub 0x%02x) PC=0x%04x",
                    ch, rnames[reg], val, sa, s->pc);
        }
        s->data[addr] = val;
        if (addr == 0x0055) s->dma_subaddr++;  /* auto-increment */
        return;
    }

    /* McBSP sub-register bank (serial port extended config).
     * SPSA (0x0038): sub-address. SPSD (0x0039): sub-data. */
    if (addr == 0x0038 || addr == 0x0039) {
        if (addr == 0x0038) s->spsa = val;
        else {
            C54_LOG("McBSP sub[0x%02x] = 0x%04x PC=0x%04x", s->spsa, val, s->pc);
        }
        s->data[addr] = val;
        return;
    }

    /* API RAM (shared with ARM) */
    if (addr >= C54X_API_BASE && addr < C54X_API_BASE + C54X_API_SIZE) {
        uint16_t woff = addr - C54X_API_BASE;
        /* SAM / HOM arbitration - CAL000 7.2.1, CAL207 9.1.
         *
         * "In HOM mode (Host Only Mode), the API RAM is dedicated to external
         * access under the control of either the ARM or the DMA controller." In
         * HOM the DSP therefore has no access to this window; the model had no
         * notion of it and both sides wrote unarbitrated.
         *
         * Measured: the DSP firmware switches HOM<->SAM ONCE PER FRAME
         * (API_CONF=0x0002 at 0xa693, back to 0x0000 at 0xa4e7).
         *
         * Two deliberately separate stages:
         *   - observation (CALYPSO_API_HOM_WATCH, default 1): counts and logs the
         *     DSP writes made during HOM, changing nothing.
         *   - enforcement (CALYPSO_API_HOM_STRICT, default 0): DROPS the write,
         *     as the silicon would. A real behaviour change, hence opt-in and to
         *     be validated under load.
         * The documentation does not say what the DSP reads in HOM, so the read
         * path is left alone. */
        {
            static int watch = -1, strict = -1;
            if (watch < 0) {
                watch  = calypso_gate("CALYPSO_API_HOM_WATCH", 1);
                strict = calypso_gate("CALYPSO_API_HOM_STRICT", 0);
                if (strict)
                    fprintf(stderr, "[c54x] API_HOM_STRICT=1: DSP writes "
                            "to the API window are DROPPED during HOM "
                            "(CAL000 §7.2.1). Behaviour change — to be "
                            "validated under load.\n");
            }
            if ((watch || strict) && calypso_xio_api_hom()) {
                static unsigned long long n_hom = 0;
                if (n_hom++ == 0 || (n_hom % 5000) == 0)
                    fprintf(stderr, "[c54x] API-HOM: DSP write to the "
                            "API window during HOM #%llu — data[0x%04x] <- 0x%04x "
                            "PC=0x%04x (%s)\n", n_hom, addr, val, s->pc,
                            strict ? "DROPPED" : "let through, observation");
                if (strict)
                    return;
            }
        }
        if (s->api_ram)
            s->api_ram[woff] = val;
        {   /* FBDET-API, DSP side: api_ram writes to d_fb_det / a_sync_demod. */
            static int _fa = -1; static unsigned _fan = 0;
            if (_fa < 0) _fa = calypso_gate("CALYPSO_FBDET_API", 0);
            if (_fa && woff >= 0xF8 && woff <= 0xFD && _fan < 40) {
                _fan++;
                fprintf(stderr, "[c54x] FBDET-API DSP api_ram[0x%02x] (word 0x%04x, %s)"
                        " <- 0x%04x PC=0x%04x insn=%u\n", woff, addr,
                        woff == 0xF8 ? "d_fb_det" : "a_sync_demod",
                        val, s->pc, s->insn_count);
            }
        }
        /* === DSP->ARM STATUS / DEMOD probe (CCCH chain tracing) ===
         * Track DSP writes to the four critical mailbox regions :
         *   (1) a_pm[3]  + a_serv_demod[4]  on read page 0  : woff 0x30..0x36
         *   (2) a_pm[3]  + a_serv_demod[4]  on read page 1  : woff 0x44..0x4A
         *   (3) a_cd[15] CCCH demod result (CLAUDE.md DWARF) : woff 0x1C2..0x1D0
         *   (4) a_cd[15] CCCH demod result (shunt DWARF v2)  : woff 0x1D2..0x1E0
         * If a_serv_demod_WP* never appears -> DSP never advances past
         * cell-search. If a_cd ranges stay silent -> CCCH demod never
         * publishes (= bridge GMSK not converging, or task-md chain
         * never reaches CCCH). */
        {
            bool in_serv = (woff >= 0x0030 && woff <= 0x0036)
                        || (woff >= 0x0044 && woff <= 0x004A);
            bool in_acd  = (woff >= 0x01C2 && woff <= 0x01E0);
            if (in_serv || in_acd) {
                static unsigned cd_log;
                const unsigned LIMIT = 400;
                if (cd_log < LIMIT) {
                    const char *tag;
                    if (woff >= 0x0030 && woff <= 0x0032) tag = "A_PM_WP0";
                    else if (woff >= 0x0033 && woff <= 0x0036) tag = "A_SERV_DEMOD_WP0";
                    else if (woff >= 0x0044 && woff <= 0x0046) tag = "A_PM_WP1";
                    else if (woff >= 0x0047 && woff <= 0x004A) tag = "A_SERV_DEMOD_WP1";
                    else tag = "A_CD";
                    fprintf(stderr,
                            "[c54x] DSP-API-WR #%u %s woff=0x%04x val=0x%04x "
                            "PC=0x%04x AR2=%04x AR3=%04x AR4=%04x AR5=%04x insn=%u\n",
                            cd_log, tag, woff, val, s->pc,
                            s->ar[2], s->ar[3], s->ar[4], s->ar[5],
                            s->insn_count);
                    cd_log++;
                    if (cd_log == LIMIT) {
                        fprintf(stderr,
                                "[c54x] DSP-API-WR log capped at %u\n", LIMIT);
                    }
                }
            }
        }
        /* Notify the ARM-side mailbox watcher (calypso_trx) so it can
         * pulse IRQ_API, mirror to dsp_ram, and run the d_fb_det hook.
         * Without this, DSP writes to NDB cells are invisible to ARM. */
        if (s->api_write_cb)
            s->api_write_cb(s->api_write_cb_opaque, woff, val);
        /* Stack-corruption watch: stack push landing in the NDB
         * mailbox region [0x0800..0x08FF]. Only fires when SP has
         * already been corrupted into that range. */
        if (addr == s->sp && addr >= 0x0800 && addr < 0x0900) {
        }
        /* Always log writes to d_dsp_page (0x08D4 ; 0x08E2 = d_dsp_state) */
        if (addr == 0x08D4) {
            C54_LOG("DSP WR d_dsp_page = 0x%04x PC=0x%04x insn=%u op[pc-2..pc+1]=%04x %04x %04x %04x",
                    val, s->pc, s->insn_count,
                    s->prog[(uint16_t)(s->pc - 2)],
                    s->prog[(uint16_t)(s->pc - 1)],
                    s->prog[s->pc],
                    s->prog[(uint16_t)(s->pc + 1)]);
        }

        /* d_spcx_rif (NDB word 2 = DSP data 0x08D6) - BSP serial port config */
        if (addr == 0x08D6) {
            C54_LOG("DSP WR d_spcx_rif = 0x%04x PC=0x%04x insn=%u op[pc-2..pc+1]=%04x %04x %04x %04x",
                    val, s->pc, s->insn_count,
                    s->prog[(uint16_t)(s->pc - 2)],
                    s->prog[(uint16_t)(s->pc - 1)],
                    s->prog[s->pc],
                    s->prog[(uint16_t)(s->pc + 1)]);
        }
        /* Full a_sync_demod + d_fb_mode write watch: every cell, no PC filter,
         * so real fb-det writes and stomp candidates are both caught. Writes from
         * PC=0x06xx are tagged [STOMP?] for easy grepping.
         * Three discriminating outcomes for d_fb_mode - the binary "FB matched"
         * flag the ARM actually tests:
         *   never written  -> the "FB confirmed" path is never reached
         *   written as 0   -> the DSP scans but never crosses the threshold
         *   written non-0 while the ARM reads 0 -> a coherence bug. */
        if (addr == 0x08F9 || addr == 0x08FA ||
            addr == 0x08FB || addr == 0x08FC || addr == 0x08FD) {
            static unsigned ts_log[5] = {0};
            static uint16_t prev_d_fb_mode = 0xFFFF;
            int idx = (addr == 0x08F9) ? 0 :
                      (addr == 0x08FA) ? 1 :
                      (addr == 0x08FB) ? 2 :
                      (addr == 0x08FC) ? 3 : 4;
            const char *name = (idx == 0) ? "d_fb_mode"  :
                               (idx == 1) ? "a_sync_TOA" :
                               (idx == 2) ? "a_sync_PM"  :
                               (idx == 3) ? "a_sync_ANG" : "a_sync_SNR";
            ts_log[idx]++;
            bool transition = (idx == 0) &&
                              (prev_d_fb_mode != 0xFFFF) &&
                              (prev_d_fb_mode != val) &&
                              (val != 0 || prev_d_fb_mode != 0);
            bool stomp_zone = (s->pc >= 0x0600 && s->pc < 0x0700);
            bool log_it = transition ||
                          (idx == 0 && val != 0) ||
                          (val != 0 && ts_log[idx] <= 50) ||
                          (ts_log[idx] % 1000) == 0;
            if (log_it) {
                C54_LOG("DSP WR %s = 0x%04x (s=%d) PC=0x%04x%s insn=%u #%u%s",
                        name, val, (int)(int16_t)val, s->pc,
                        stomp_zone ? " [STOMP?]" : "",
                        s->insn_count, ts_log[idx],
                        transition ? " *TRANSITION*" : "");
            }
            if (idx == 0) prev_d_fb_mode = val;
        }
        /* d_fb_det (NDB word 36 = DSP data 0x08F8). The firmware FB-det path
         * treats the correlator output as Q15 signed. Logs every write (thinned
         * past 200) and dumps the adjacent NDB cells [0x08F0..0x0900] so the
         * correlator output, the flag and the a_sync_demod fields can be read
         * together. */
        if (addr == 0x08F8) {
            static unsigned fbd_log = 0;
            /* Filter out stack-stomp at d_fb_det: only PCs known to be
             * actual fb-det correlator stores (0x8d33, 0x8eb9, 0x8f51) get
             * the full per-write log + NDB+DARAM dumps. Other PCs (e.g.
             * 0xb906 push site, 0x7763/0x7764 SP-overflow) get a counted
             * one-line tag so we don't lose visibility on them, but they
             * stop polluting the watch stream. */
            bool real_fbdet = (s->pc == 0x8d33 || s->pc == 0x8eb9 ||
                               s->pc == 0x8f51);
            /* FBDET-DIVERSITY: count distinct values per 1M-insn window.
             * 1 = DSP pegged on stale data. >5 = real scan. Discriminates
             * "BSP delivers fresh I/Q" from "DSP recorrelates same window". */
            if (real_fbdet) {
                static uint16_t recent_vals[8] = {0};
                static unsigned next_window = 1000000;
                static int n_distinct = 0;
                int seen = 0;
                for (int i = 0; i < 8; i++) {
                    if (recent_vals[i] == val) { seen = 1; break; }
                }
                if (!seen) {
                    recent_vals[n_distinct & 7] = val;
                    n_distinct++;
                }
                if (s->insn_count >= next_window) {
                    C54_LOG("FBDET-DIVERSITY window=%uM distinct=%d",
                            next_window / 1000000, n_distinct);
                    n_distinct = 0;
                    for (int i = 0; i < 8; i++) recent_vals[i] = 0;
                    next_window = (s->insn_count / 1000000 + 1) * 1000000;
                }
            }
            if (real_fbdet && (fbd_log < 200 || (fbd_log % 1000) == 0)) {
                C54_LOG("DSP WR d_fb_det = 0x%04x (s=%d) PC=0x%04x insn=%u op[pc-2..pc+1]=%04x %04x %04x %04x",
                        val, (int)(int16_t)val, s->pc, s->insn_count,
                        s->prog[(uint16_t)(s->pc - 2)],
                        s->prog[(uint16_t)(s->pc - 1)],
                        s->prog[s->pc],
                        s->prog[(uint16_t)(s->pc + 1)]);
                C54_LOG("  NDB[0x08F0..0x0900]: %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x",
                        s->data[0x08F0], s->data[0x08F1], s->data[0x08F2], s->data[0x08F3],
                        s->data[0x08F4], s->data[0x08F5], s->data[0x08F6], s->data[0x08F7],
                        val,             s->data[0x08F9], s->data[0x08FA], s->data[0x08FB],
                        s->data[0x08FC], s->data[0x08FD], s->data[0x08FE], s->data[0x08FF],
                        s->data[0x0900]);
                if (fbd_log < 5) {
                    C54_LOG("  DARAM[0x3FB0..0x3FBF]: %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x %04x",
                            s->data[0x3FB0], s->data[0x3FB1], s->data[0x3FB2], s->data[0x3FB3],
                            s->data[0x3FB4], s->data[0x3FB5], s->data[0x3FB6], s->data[0x3FB7],
                            s->data[0x3FB8], s->data[0x3FB9], s->data[0x3FBA], s->data[0x3FBB],
                            s->data[0x3FBC], s->data[0x3FBD], s->data[0x3FBE], s->data[0x3FBF]);
                }
            } else if (!real_fbdet) {
                static unsigned other_pc_count = 0;
                other_pc_count++;
                if (other_pc_count == 1 || other_pc_count == 100 ||
                    other_pc_count == 10000 || other_pc_count == 1000000) {
                    C54_LOG("d_fb_det NON-FBDET-PC write #%u val=0x%04x PC=0x%04x SP=0x%04x",
                            other_pc_count, val, s->pc, s->sp);
                }
            }
            /* d_fb_det zero-override trace. Measured race window: the DSP
             * writes a high SNR (e.g. 0x7902, 0x7766) at the fb-det PCs, then
             * something zeroes d_fb_det before the ARM reads it; the ARM sees 200
             * times 0x0000, finds no FB and retries L1CTL_FBSB_REQ forever.
             * Captures EVERY write of 0 to 0x08F8 with full context, to identify
             * the zeroing PCs and reconstruct the condition (threshold check,
             * post-correlation reset, error path). Cap 200. */
            if (val == 0) {
                static unsigned zero_log = 0;
                if (zero_log < 200) {
                    C54_DBG("FBDET", "D_FB_DET ZERO-WR #%u PC=0x%04x op=0x%04x prev=0x%04x "
                            "A=%010llx B=%010llx T=0x%04x ST0=0x%04x ST1=0x%04x insn=%u",
                            zero_log + 1,
                            s->pc, s->prog[s->pc],
                            s->data[0x08F8],
                            (unsigned long long)(s->a & 0xFFFFFFFFFFLL),
                            (unsigned long long)(s->b & 0xFFFFFFFFFFLL),
                            s->t, s->st0, s->st1, s->insn_count);
                    zero_log++;
                }
            }
            /* Transition trace : non-zero -> zero (the override moment).
             * Logs whenever d_fb_det was non-zero just before this write
             * but the new write makes it zero. Cap 100. */
            if (val == 0 && s->data[0x08F8] != 0) {
                static unsigned override_log = 0;
                if (override_log < 100) {
                    C54_DBG("FBDET", "D_FB_DET OVERRIDE #%u prev=0x%04x → 0 PC=0x%04x op=0x%04x "
                            "A=%010llx ST0=0x%04x insn=%u",
                            override_log + 1,
                            s->data[0x08F8], s->pc, s->prog[s->pc],
                            (unsigned long long)(s->a & 0xFFFFFFFFFFLL),
                            s->st0, s->insn_count);
                    override_log++;
                }
            }
            /* Non-zero SET trace plus SET->CLEAR delta, the mirror of ZERO-WR.
             * Captures every write of a non-zero value to 0x08F8 to identify who
             * sets "FB found" and how many cycles it survives before a clear.
             * A delta below 100 insn points at an opcode bug hitting immediately;
             * a delta of thousands of insn is a legitimate timing race between
             * the DSP set and the ARM read. */
            {
                static uint64_t last_set_insn;
                static uint16_t last_set_val;
                static uint16_t last_set_pc;
                static unsigned set_log_n = 0;
                static unsigned delta_log_n = 0;
                if (val != 0) {
                    /* SET event */
                    if (set_log_n < 500) {
                        C54_DBG("FBDET", "D_FB_DET SET #%u val=0x%04x PC=0x%04x op=0x%04x "
                                "prev=0x%04x A=%010llx insn=%u",
                                set_log_n + 1,
                                val, s->pc, s->prog[s->pc],
                                s->data[0x08F8],
                                (unsigned long long)(s->a & 0xFFFFFFFFFFLL),
                                s->insn_count);
                        set_log_n++;
                    }
                    last_set_insn = s->insn_count;
                    last_set_val = val;
                    last_set_pc = s->pc;
                } else if (s->data[0x08F8] != 0 && last_set_insn != 0) {
                    /* CLEAR after non-zero - log delta */
                    uint64_t delta = (uint64_t)s->insn_count - last_set_insn;
                    if (delta_log_n < 100) {
                        C54_LOG("D_FB_DET SET-TO-CLEAR-DELTA #%u "
                                "set_PC=0x%04x set_insn=%llu set_val=0x%04x "
                                "clear_PC=0x%04x clear_insn=%u delta=%llu cycles",
                                delta_log_n + 1,
                                last_set_pc, (unsigned long long)last_set_insn,
                                last_set_val, s->pc, s->insn_count,
                                (unsigned long long)delta);
                        delta_log_n++;
                    }
                }
            }
            fbd_log++;
        }
    }

    /* Log DARAM writes to code target area and count total */
    if (addr >= 0x0020 && addr < 0x0800) {
        static int dw_total = 0;
        dw_total++;
        if (addr >= 0x1200 && addr <= 0x1240) {
            C54_LOG("DARAM WR [0x%04x] = 0x%04x PC=0x%04x insn=%u",
                    addr, val, s->pc, s->insn_count);
        }
        if (dw_total == 1 || dw_total == 100 || dw_total == 1000 || dw_total == 10000)
            C54_LOG("DARAM write count: %d (last: [0x%04x]=0x%04x)", dw_total, addr, val);
    }

    /* Frame-IT probe: who writes the flags the wedged DSP polls (data[0x006e],
     * data[0x585f])? Separates an ISR relocation from a hardware write. No write
     * at all, or a value never matching what is expected, means the flag is never
     * set and the DSP deadlocks. */
    if (addr == 0x006e || addr == 0x585f || addr == 0x8a44) {
        static uint32_t fw_n = 0;
        if (fw_n < 80) {
            fprintf(stderr, "[c54x] FLAGWR data[0x%04x] 0x%04x→0x%04x PC=0x%04x "
                    "INTM=%d insn=%u\n", addr, s->data[addr], val, s->pc,
                    !!(s->st1 & ST1_INTM), s->insn_count);
            fw_n++;
        }
    }

    /* SBSLOT-WR (read-only, cap 300): who writes the SB slots
     * a_serv_demod[D_TOA] in db_r (p0 data[0x0830], p1 data[0x0844]) and a_sch[3]
     * (p0 data[0x083a], p1 data[0x084e])? Separates a scatter write from another
     * writer from never written. Logs PC, opcode, A low and value. */
    if (addr == 0x0830 || addr == 0x0844 || addr == 0x083a || addr == 0x084e) {
        static unsigned sbw_n = 0;
        if (sbw_n < 300) {
            const char *what = (addr == 0x0830) ? "SERV_TOA_p0" :
                               (addr == 0x0844) ? "SERV_TOA_p1" :
                               (addr == 0x083a) ? "A_SCH3_p0"   : "A_SCH3_p1";
            fprintf(stderr, "[c54x] SBSLOT-WR %s data[0x%04x] 0x%04x->0x%04x "
                    "PC=0x%04x op=0x%04x A=0x%010llx insn=%u\n",
                    what, addr, s->data[addr], val, s->pc,
                    prog_fetch(s, s->pc),
                    (unsigned long long)(s->a & 0xFFFFFFFFFFULL), s->insn_count);
            sbw_n++;
        }
    }

    /* Who writes d_fb_mode (0x08f9) with garbage (> 1)? The detector runs but
     * d_fb_mode was measured at 0x435b instead of 0 or 1, so the window or the
     * scaling is wrong; a runaway AR2 with BK=0 would corrupt it. Names the
     * corrupter. */
    if (addr == 0x08f9 && val > 1) {   /* garbage only (value other than 0/1) */
        static uint32_t fm_n = 0;
        if (fm_n < 40) {
            fprintf(stderr, "[c54x] FBMODE-GARBAGE data[0x08f9] 0x%04x→0x%04x PC=0x%04x "
                    "op=0x%04x SP=0x%04x AR2=%04x AR3=%04x BK=%04x %s insn=%u\n",
                    s->data[0x08f9], val, s->pc, prog_fetch(s, s->pc),
                    s->sp, s->ar[2], s->ar[3], s->bk,
                    (s->sp == 0x08f9) ? "<<< SP-PUSH" :
                    (s->ar[2] == 0x08f9 || s->ar[2] == 0x08f8) ? "<<< AR2-STORE" : "?",
                    s->insn_count);
            fm_n++;
        }
    }

    /* DISPATCH_INSTALL, "init" mode - the crutch grafts onto the init routine
     * instead of fighting it.
     *
     * In the older "dispatch" mode it reinstalled data[0x43d8] on every pass of
     * the dispatcher (exec_pc == 0xb01c) while the init routine at 0xbb00 put its
     * 0xab38 back. Measured [2026-07-30]: 2894 rewrites by 0xbb00 (~1447
     * re-inits) and 156550 POST-BOOTSTUB-RET at PC=0x0000; the same evening's A/B
     * showed zero of both without the crutch. The storm was self-inflicted by the
     * fight, not a firmware defect.
     *
     * Here the INIT write is intercepted instead: 0xbb00 writes 0xab38, that
     * value is seen as-is by the mailbox monitor and by WATCH-WR (both placed
     * above, so the trace stays honest), and the substitution happens just before
     * the store. One write per init, no conflict, deterministic ordering.
     *
     * @BEQUILLE - DISPATCH_INSTALL_AT=init  (with CALYPSO_DISPATCH_INSTALL=0xNNNN)
     *   masque  : the routine that should install a real handler in 0x43d8; the
     *             slot no longer holds what the ROM put there.
     *   retirer : as soon as it is known who must populate 0x43d8. The gate
     *             already stays silent if a value other than 0xab38 appears, so
     *             it will not hide a real installer showing up.
     */
    if (addr == 0x43d8) {
        static int _dg = -1, _dgv = -1; static unsigned _dgn = 0;
        if (_dg < 0) {
            const char *m = calypso_getenv("CALYPSO_DISPATCH_INSTALL_AT");
            _dg = (m && strcmp(m, "init") == 0) ? 1 : 0;
            const char *v = calypso_getenv("CALYPSO_DISPATCH_INSTALL");
            _dgv = (v && *v) ? (int)strtoul(v, NULL, 0) : -1;
            if (_dg && _dgv >= 0)
                fprintf(stderr, "[c54x] DISPATCH-GRAFT armed: every write of 0xab38 "
                        "to data[0x43d8] becomes 0x%04x (init mode, CRUTCH — the "
                        "dispatch mode is disabled)\n", (unsigned)_dgv);
        }
        if (_dg && _dgv >= 0 && val == 0xab38) {
            if (_dgn++ < 20)
                fprintf(stderr, "[c54x] DISPATCH-GRAFT #%u: the init (PC=0x%04x) writes "
                        "0xab38 to data[0x43d8] -> graft 0x%04x insn=%u\n",
                        _dgn, s->pc, (unsigned)_dgv, s->insn_count);
            val = (uint16_t)_dgv;
        }
    }

    s->data[addr] = val;
}

/* 23-bit program address translation : honors XPC for >=0x8000 (extended
 * program memory / banked area), passes through for <0x8000 (common bank 0).
 * Shared by prog_fetch and prog_read so they cannot diverge again.
 * OVLY (DARAM mirror) is handled at call site because it routes to s->data[]. */
inline uint32_t c54x_prog_xlate(const C54xState *s, uint16_t addr16)
{
    /* Only the 0x8000-0xDFFF window is banked by XPC (PROM0/2/3 overlay).
     * 0xE000-0xFFFF is fixed ROM (PROM1, mirrored at prog[0xE000+]) and is not
     * banked on silicon. Applying XPC above 0xE000 makes PC=0xee00 with XPC=3
     * fetch prog[0x3ee00], past the 8K of PROM3, which reads as empty (op=0x0000)
     * and sends the post-correlator FB stage running away. High ROM must ignore
     * XPC. */
    /* EXCEPT IN PAGES 1 AND 2: PROM1 (0x18000) and PROM2 (0x28000) are 32K and cover their own
     * 0xE000-0xFFFF, unrelated to the PDROM (15886 bytes differ out of 16384). 1:bc82 `call 0xe4d1`
     * (PROM1 routine "ld #150,dp") must not execute PDROM 0xe4d1, the middle of the FR codec
     * unpacking, which with AR5=0xffff does `stl b,*ar5+` then `andm #0x1f8,*ar5` on the IMR
     * (MMR 0): IMR=0, mute DSP, PM=0 on every TCH frame, L1 RECOVERY and network loss in call.
     * PROM3 (8K) keeps the page 0 fallback. CALYPSO_XPC_HAUT=0: page 0 fallback for all pages. */
    if (addr16 >= 0x8000 && (addr16 < 0xE000 || c54x_xpc_haut_banque(s->xpc))) {
        return (((uint32_t)s->xpc << 16) | addr16) & (C54X_PROG_SIZE - 1);
    }
    return addr16;   /* 0x0000-0x7FFF on-chip + 0xE000-0xFFFF PDROM in page 0 (and 3) */
}

int g_c54x_xpc_haut = -1;
int c54x_xpc_haut_init(void)
{
    if (g_c54x_xpc_haut < 0) {
        g_c54x_xpc_haut = calypso_gate("CALYPSO_XPC_HAUT", 1);
        fprintf(stderr, "[c54x] XPC-HAUT %s : 0xE000-0xFFFF %s\n", g_c54x_xpc_haut ? "ACTIVE" : "INACTIVE",
                g_c54x_xpc_haut ? "banked by XPC in pages 1 and 2 (PROM1/PROM2)" : "always in page 0");
    }
    return g_c54x_xpc_haut;
}

/* Out-of-line definition, kept for the external callers (pont.c); the core
 * goes through the inline copy of c54x_internal.h. */
#undef prog_fetch
uint16_t prog_fetch(C54xState *s, uint16_t pc)
{
    if ((s->pmst & PMST_OVLY) && pc >= c54x_ovly_bas() && pc < 0x2800)
        return s->data[pc];
    return s->prog[c54x_prog_xlate(s, pc)];
}

/* Floor of the OVLY alias. 0x0000-0x005F are mapped registers, 0x0060-0x007F is
 * the DARAM scratch pad. The SCH filter bank fills data[0x0060..0x0066] with MVDD
 * (prologue 0x8336) then reads those coefficients back with FIRS at
 * pmad=0x0061..0x0064, i.e. through PROGRAM space, which only works if the
 * scratch pad is visible there. With the floor at 0x80 the read fell through to
 * unloaded ROM and returned 0xF4E4 (measured: FIRS #1 pmad=0x0063,
 * coef(prog)=0xf4e4). Gate CALYPSO_OVLY_SCRATCH, default 1.
 * Warning: GLOBAL effect - the alias serves everything executed or read in
 * overlay. */
uint16_t g_c54x_ovly_bas = 0;   /* cache for c54x_prog_fetch_vite */
uint16_t c54x_ovly_bas(void)
{
    static int g = -1;
    if (g < 0) {
        g = calypso_gate("CALYPSO_OVLY_SCRATCH", 1);
        g_c54x_ovly_bas = g ? 0x0060 : 0x0080;
        fprintf(stderr, "[c54x] OVLY-SCRATCH %s: floor of the program alias "
                "at 0x%04x (DARAM scratch-pad 0x0060-0x007F %s)\n",
                g ? "ACTIVE" : "INACTIVE", g ? 0x0060 : 0x0080,
                g ? "VISIBLE as program" : "outside alias");
    }
    return g ? 0x0060 : 0x0080;
}

uint16_t prog_read(C54xState *s, uint32_t addr)
{
    uint16_t addr16 = addr & 0xFFFF;
    if ((s->pmst & PMST_OVLY) && addr16 >= c54x_ovly_bas() && addr16 < 0x2800)
        return s->data[addr16];
    return s->prog[c54x_prog_xlate(s, addr16)];
}

void prog_write(C54xState *s, uint32_t addr, uint16_t val)
{
    uint16_t addr16 = addr & 0xFFFF;
    /* PROM1 (0xE000-0xFFFF) is ROM - reject writes */
    if (addr16 >= 0xE000) return;
    if ((s->pmst & PMST_OVLY) && addr16 >= c54x_ovly_bas() && addr16 < 0x2800)
        s->data[addr16] = val;
    if (addr16 >= 0x8000) {
        uint32_t ext = ((uint32_t)s->xpc << 16) | addr16;
        ext &= (C54X_PROG_SIZE - 1);
        s->prog[ext] = val;
    }
    s->prog[addr16] = val;
}

/* ================================================================
 * Addressing mode helpers
 * ================================================================ */

/* Canonical C54x circular addressing (SPRU172, tic54x-dis.c): step is +/-1 or
 * +/-AR0, with |step| <= BK. BK=0 means linear - STM #0,BK is deliberate and
 * must not wrap.
 *
 * "base = ar - (ar % bk)" puts the base on a grid of multiples of BK. The C54x
 * does not work that way: the buffer starts at an address whose low N bits are
 * zero, with 2^N >= BK; the index is ARn & (2^N-1) and the base ARn & ~(2^N-1).
 *
 * Measured [2026-07-29] on the firmware DMA request queue (BK=14):
 *     ring at 0x4340   old:     0x4340 % 14 = 10 -> base 0x4336, index 10
 *                      correct: mask 0x0F        -> base 0x4340, index 0
 * The emulator therefore placed the ring at 0x4336..0x4343, straddling 0x433e and
 * 0x433f - the two pointers of the OTHER queue. Queue 2's pointer wandered
 * through 0x433d..0x433f and overwrote queue 1: corrupt accounting, then
 * `orm *(0x3f92), #0x0008` at 0xaa83 = DSP_ERR_DMA_PROG, reported to the ARM
 * ("DSP Error Status: 8", 605 times).
 *
 * Warning: like any ISA fix the effect is GLOBAL - circular addressing also
 * serves the filters and the I/Q buffers. CALYPSO_CIRC_BASE_MOD=1 restores the
 * old computation for A/B comparison. */
uint16_t c54x_circ_ref(uint16_t ar, int step, uint16_t bk)
{
    if (bk == 0) return (uint16_t)(ar + step);

    static int _vieux = -1;
    if (_vieux < 0) _vieux = calypso_gate("CALYPSO_CIRC_BASE_MOD", 0);

    uint16_t base, masque;
    int idx;

    if (_vieux) {
        base = (uint16_t)(ar - (ar % bk));
        idx  = (int)(ar % bk) + step;
    } else {
        unsigned n = 0;
        while ((1u << n) < (unsigned)bk) n++;   /* N such that 2^N >= BK */
        masque = (uint16_t)((1u << n) - 1u);
        base   = (uint16_t)(ar & (uint16_t)~masque);
        idx    = (int)(ar & masque) + step;
    }
    if (idx >= (int)bk) idx -= bk;
    else if (idx < 0)   idx += bk;
    return (uint16_t)(base + idx);
}

/* AR post-modification for the dual-operand and parallel families
 * (SPRU131G Table 5-8):
 *   00 = *ARi (none)   01 = *ARi-   10 = *ARi+   11 = *ARi+0% (circular, BK)
 * Uses c54x_circ_ref, whose base is aligned on 2^N, not on a grid of multiples
 * of BK. */
void c54x_par_postmod(C54xState *s, int ar, int mod)
{
    switch (mod) {
    case 1: s->ar[ar]--; break;
    case 2: s->ar[ar]++; break;
    case 3: s->ar[ar] = c54x_circ_ref(s->ar[ar], +(int16_t)s->ar[0], s->bk); break;
    default: break;
    }
}

/* ================================================================
 * Bit-reversed (reverse carry) addressing
 *     mode 7 = *ARn+0B      mode 4 = *ARn-0B
 *
 * These two modes used to be treated as a flat +/-AR0. The probe that shows they
 * matter: PDROM 0xf1b3 `mar *AR2+0B` (smem=0xBA -> mod=7, AR2), in the FB/SB
 * correlator region, right after the correlation loop (0xf16c..0xf17e) and the
 * 512-word `norm` pass (0xf195..0xf19b) - the bit reversal of an FFT.
 *
 * An FFT whose reverse carry is ignored yields plausible magnitudes and phase but
 * a wrong BIN ORDER: the angle converges (measured: -6 Hz, stable) while the peak
 * POSITION is wrong or pinned to the window edge (measured: TOA=39, the r39 edge,
 * or aberrant).
 *
 * Semantics (SPRU131G): the carry propagates towards the LOW-order bits instead
 * of the high ones. Exact loop-free equivalent: reverse the bits of both
 * operands, add normally, reverse the result.
 *
 * Warning: GLOBAL effect - these modes serve every FFT/IFFT in the firmware.
 * ================================================================ */
static inline uint16_t c54x_bitrev16(uint16_t v)
{
    v = (uint16_t)(((v & 0xAAAAu) >> 1) | ((v & 0x5555u) << 1));
    v = (uint16_t)(((v & 0xCCCCu) >> 2) | ((v & 0x3333u) << 2));
    v = (uint16_t)(((v & 0xF0F0u) >> 4) | ((v & 0x0F0Fu) << 4));
    v = (uint16_t)(((v & 0xFF00u) >> 8) | ((v & 0x00FFu) << 8));
    return v;
}

uint16_t c54x_revcarry(C54xState *s, uint16_t ar, uint16_t ar0, int sub)
{
    uint16_t plat = (uint16_t)(sub ? (ar - ar0) : (ar + ar0));
    uint16_t r;
    r = c54x_bitrev16(ar);
    r = (uint16_t)(sub ? (r - c54x_bitrev16(ar0)) : (r + c54x_bitrev16(ar0)));
    r = c54x_bitrev16(r);
    {   /* Probe: proves the mode is actually exercised and shows the gap with
         * the flat computation. Capped - never derive a rate from it. */
        static unsigned n = 0;
        if (n < 24) {
            n++;
            fprintf(stderr, "[c54x] BITREV #%u PC=0x%04x AR=0x%04x %c AR0=0x%04x "
                    "-> 0x%04x (flat: 0x%04x) insn=%u\n",
                    n, s->pc, ar, sub ? '-' : '+', ar0, r, plat, s->insn_count);
        }
    }
    return r;
}
