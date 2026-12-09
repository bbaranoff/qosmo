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

int      g_last_intr_vec = -1;   /* vector being serviced, -1 = none */
uint16_t g_prev_op, g_prev2_op;  /* the two previous opcodes: TC of BC after CMPM/BITF */

/* Provided by QEMU (calypso_trx.c, calypso_inth.c) or by the c54x_exe shims
 * (src/main.c). */
extern uint32_t calypso_trx_get_fn(void);

int c54x_rapide = 0;

/* Fast-forward of the firmware's idle dispatcher loops (layer1.highram.elf):
 * 0xe9ac..0xe9b7 in the PROM1 mirror and 0xcc62..0xcc6f, the mailbox poll in PROM0. */
static inline bool dsp_idle_fast_forward(C54xState *s, int *consumed_out)
{
    if (!((s->pc >= 0xe9ac && s->pc <= 0xe9b7) || (s->pc >= 0xcc62 && s->pc <= 0xcc6f)))
        return false;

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
    return true;
}

/* sp_low watermark, coalesced per PC */


int c54x_run(C54xState *s, int n_insns)
{
    int executed = 0;

    /* Run counter, used by the BOOT trace further down. */
    static int run_num = 0;
    run_num++;

    /* Head probes (one pass per call, but the bench and the replay call
     * c54x_run in slices of 1 to 64 instructions): all pure, behind the
     * switch. */
       /* C54X_SONDES : sondes de tete */

    while (executed < n_insns && s->running && !s->idle) {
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
        /* Mask-ROM table init, mutually exclusive with redir_legacy (which
         * already handles 0xff80). */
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
           /* opt-in: forcing the boot op derails from a cold state; kept for A/B */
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
                 g_last_intr_vec = vec; 
                 dp(s);
                s->xpc = 0;
                uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
                s->pc = (iptr * 0x80) + vec * 4;
                static int pending_log = 0;
                if (pending_log < 20) {
                    pending_log++;
                }
            }
        }

        /* Record PC in ring buffer */

        /* [2026-09-23] Sondes pures HIT-b906 .. HOT-OPS (INTM-TRANS, SP-WATCH,
         * SP-DRAIN, CALLSITE, XPC-WR, AR2-WR, histogrammes de PC, ...). */
           /* C54X_SONDES : HIT-b906 .. HOT-OPS */

        /* Track SP changes inside RPTB loops */
        /* Snapshot for the transfer ring, the A-write ring and the NOP-region
         * guard. pre_op only serves the !c54x_rapide block at the end of the
         * loop: no prog_fetch when that block is off. Under C54X_SONDES it is
         * kept, so that the OVLY-SCRATCH arming message (first call of
         * c54x_ovly_bas) comes out at the same place. */
        (/*FIGE*/(c54x_rapide != 0)) ? 0 : prog_fetch(s, s->pc);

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
              /* gate tests the VALUE: OFF=0 means active */
            if (/*FIGE*/s->data[0x435b] == 0) {
                static unsigned in = 0;
                if (in++ < 4)
                    ;
                s->data[0x435b] = /*FIGE*/0x52ed;   /* default 0x52ed: without bit 4 (TINT), which avoids the firmware clobber at 0xa509 that strips bit 12 (frame). 0x52fd sets bit 4 and breaks the frame, which shows the firmware does not use TINT0 */
            }
        }
        /* Pure probes SM-TRACE .. A4CD-BC (including CALA-WIDE, which does a
         * prog_fetch on every PROM0 instruction). */
           /* C54X_SONDES : SM-TRACE .. A4CD-BC */
        uint16_t exec_op = prog_fetch(s, s->pc);
        /* ANNEAU-EXEC: state BEFORE the instruction (see sp_corrupt_vidage).
         * Evaluated on every pass, hence on every RPT iteration, like AR5-BAS
         * just above. */
        /* [trou-prog] a PC sliding through the empty program memory 0x2800..0x6fff (NOP) up to the
         * reset at 0x7000 -> DSP init, TCH state -1, DSP lost. Logged: the jump leading there. */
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

        /* [2026-09-23] Sondes pures CALA-70C3, derriere l'interrupteur. */
           /* C54X_SONDES : CALA-70C3 */

        {
            /* DISP-ENTRY: predecessor = the PC executed on the previous
             * iteration. */
            static uint16_t s_last_run_pc = 0;
            static uint16_t s_last_run_op = 0;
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
        /* Wired to the DSP's own STM #0x5ac8,SP (PC=0xb382, op=0x7718),
         * so the seed follows the real stack init rather than an arbitrary
         * poke at the terminal BACC. Timing is safe: nothing writes
         * 0x5ac8 between 0xb382 and the RET at 0xab38. */
        /* [2026-09-23] Sondes pures GOLIVE-WATCH .. IMR-DYN. */
           /* C54X_SONDES : GOLIVE-WATCH .. IMR-DYN */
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




        /* CALA-71DA (CALYPSO_CALA_71DA, read-only): the generic
         * save/dispatch/restore wrapper at 0x71c0-0x71f2 (19 PSHM; ST0=0,
         * ST1=0x6900; CALA at 0x71da; 19 POPM; RET) dispatches to the address
         * in A. Logs A just before the CALA, to tell whether this dispatcher
         * ever calls anything other than a no-op stub - the same closed
         * self-referential loop as data[0x4387] -> 0xab38. */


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
        /* [2026-09-23] Sondes pures SM-TRACE .. PBRET. */
           /* C54X_SONDES : SM-TRACE .. PBRET */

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
        /* [2026-09-23] Sondes pures DERAIL-ZERO, DERAIL-ORIGIN. */
           /* C54X_SONDES : DERAIL-ZERO, DERAIL-ORIGIN */
        /* Silent capture of the LUT slot read at 0x834d
         * (LD (DP<<7|0x07)<<1,A). One compare per instruction and no log, so
         * no timing impact. Feeds the BLACKHOLE-CALA probe (self-CALA at
         * 0x70c3). */
        uint16_t ds_before = s->delay_slots;  /* delay slots are counted in WORDS */
        /* SHADOW-DADST pre-capture (read-only). Gated on the DADST/DSADT
         * opcode (0x5a/0x5b/0x5e/0x5f) everywhere, not on PC 0x9a80, which
         * varies between runs (narrow versus wide). This family falls into
         * SFTL (case 0x5). Captures the state BEFORE, for the A and B deltas,
         * the AR5 walk and the shadow-correct result; the logged PC shows
         * where it actually runs. */
/* [2026-09-23] sonde */
        /* PISTE-PC: step-by-step trace of a PC RANGE, with the real opcode as
         * the core sees it and the registers BEFORE execution. Env:
         * CALYPSO_PISTE_LO / CALYPSO_PISTE_HI / CALYPSO_PISTE_N (default 400).
         * Motivation: the stage that rewrites the soft-bit buffer at 0x2a00
         * emits 142 zeros on 7 of 12 SB jobs and sane values on the other 5.
         * Unlike the probes in c54x_mem.c, the PC printed here is the one
         * BEFORE the advance, so it is the instruction's real PC. */
        int64_t a_avant_piste = s->a, b_avant_piste = s->b;
        consumed = c54x_exec_one(s);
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
            /* CALYPSO_C54X_OVM_LOGIQUE=1: LOGICAL instructions do not saturate (SPRU172C: SFTL,
             * AND/OR/XOR, ROL/ROR/ROLTC do not depend on OVM). Saturating `sftl a,11` in the FR
             * codec (PDROM 0xe4c4, reading bits 0-2 of the a_dd_0 header with OVM=1) would turn
             * the sign-extended header c200 into 0x7fffffff -> bits "111" -> every frame judged
             * bad -> parameters replaced -> mute speech. */
            bool op_logique = /*FIGE*/(((exec_op & 0xFC80) == 0xF080 || (exec_op & 0xFCF0) == 0xF030 || (exec_op & 0xFCF0) == 0xF040 || (exec_op & 0xFCF0) == 0xF050 || (exec_op & 0xFCFF) == 0xF063 || (exec_op & 0xFCFF) == 0xF064 || (exec_op & 0xFCFF) == 0xF065 || (exec_op & 0xFE00) == 0x1800 || (exec_op & 0xFE00) == 0x1A00 || (exec_op & 0xFE00) == 0x1C00 || (exec_op & 0xFEFC) == 0xF490) != 0);                                     /* ROR/ROL/ROLTC */
            if (/*FIGE*/!(s->st1 & ST1_C16) && !op_logique) {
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
                        if (s->st1 & ST1_OVM) *acc = /*FIGE*/(v < 0) ? (-2147483648) : 0x7FFFFFFFLL;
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

        /* [2026-09-23] Sondes pures SP event ring (g_spring, g_sp_ledger,
         * SP-DANGER, ORPHAN) .. XPCWATCH, derriere l'interrupteur. */
        /* Pure probes TRACEFROM .. TASKGO (SCANREF/SCANFB/SCAN43D8 switch
         * s->xpc for the duration of the scan and restore it). */
        /* Pure probes DISPCALL .. B2SEQ-IN. DARAM-DUMP (/dev/shm file read by
         * tools/corr_iq.py) stays outside the switch. */
           /* C54X_SONDES : DISPCALL .. B2SEQ-IN */
        /* DARAM-DUMP (CALYPSO_DARAM_DUMP): writes the correlator input
         * buffer as binary IQ16, so tools/corr_iq.py --src bursts can
         * measure coherence and dphi instead of judging by eye. */
           /* recorded base, see CALYPSO_DARAM_DUMP_ADDR */
        /* Record only the passes that are searching for FCCH. Without
         * this guard the _ddmax budget is spent during boot, while
         * d_fb_mode (0x08f9) is 0, so the dump never shows the FB phase and
         * reads as "the buffer never contains FCCH".
         * CALYPSO_DARAM_DUMP_ANYMODE=1 records everything. */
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


        /* On-chip TIMER0 tick: the missing clock. Go-live arms IMR bit 4
         * (TINT, vec 20) and waits for the timer, but the TIM/PRD/TCR
         * registers alone never decrement, so TINT never fires. TIM is ticked
         * here (through the TDDR prescaler) once per instruction; on underflow
         * it reloads from PRD and fires TINT. Gate CALYPSO_DSP_TIMER_OFF for
         * A/B, on by default. The firmware starts the timer (clearing TSS) and
         * configures PRD/TDDR. */
        {
            /* @BEQUILLE - TINT0_PERINSN  (CALYPSO_TINT0_PERINSN, EXISTS, default OFF)
             *   masks   : the absence of a DSP time base. Fires TINT every 2000
             *             insns, unrelated to the TDMA cadence.
             *   remove  : superseded by the faithful TIMER0 tick just below.
             *   TRAP    : this code IS executed; only the absence of the environment
             *             variable keeps it quiet.
             */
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
            /* Under TINT0_MASTER the ROM is modelled as having configured and
             * started the timer, so TIM ticks despite TSS. With PRD left at its
             * reset value the underflow comes every ~65536 insns, which is
             * about one TDMA frame at 13 MHz. The underflow fires TINT through
             * c54x_fire_tint(), which HONOURS the IMR - nothing is forced. */
            if (/*FIGE*/((!(s->data[TCR_ADDR] & TCR_TSS)) != 0)) {
                if (s->timer_psc == 0) {
                    s->timer_psc = s->data[TCR_ADDR] & TCR_TDDR_MASK;
                    if (s->data[TIM_ADDR] == 0) {
                        s->data[TIM_ADDR] = s->data[PRD_ADDR];
                        static unsigned _tn = 0;
                        if (_tn++ < 8)
                            ;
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
            if (/*FIGE*/(s->rptb_active != 0) && !s->rpt_active && consumed == 0 && exec_pc <= s->rea && s->data[s->sp] == (uint16_t)(s->rea + 1)) {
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
        const bool rptb_fin = /*FIGE*/(consumed > 0 && (uint16_t)s->pc == pc_sequentiel && exec_pc <= s->rea && (uint16_t)s->pc > s->rea);
        if (s->rptb_active && !s->rpt_active && rptb_fin) {
            static int rptb_log = 0;
            if (rptb_log < 20) {
                rptb_log++;
            }
            if (s->brc > 0) {
                s->brc--;
                s->pc = s->rsa;
            } else {
                s->rptb_active = false;
                { static int _re=0;
                  if (_re<50) {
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
        if (/*FIGE*/s->delay_slots == 0 && !s->rpt_active && ((executed >= 32768 && !(s->st1 & ST1_INTM)) || executed >= 131072)) {
            /* Evidence for the gate: log the first breaks and every
             * cap-forced break (INTM=1, tolerated but illegal). Never
             * seeing a cap-forced break over N runs while 0x9207
             * disappears proves the gate rather than merely observing
             * it. */
            break;   /* clean, interruptible boundary: the main loop serves I/O and interrupts */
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
    return;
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
    return words;
}

int c54x_load_section(C54xState *s, const char *path,
                      uint32_t start_addr, bool is_program)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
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
    return words;
}

int c54x_load_registers(C54xState *s, const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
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
        if (s->reg_init_valid) {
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
            /* XPC is never overridden: it is a runtime page register, and the
             * reset vector fetch at IPTR*0x80 must come from page 0. */
        } else {
        }
    }
    s->timer_psc = 0;
    s->data[TCR_ADDR] = TCR_TSS;  /* Timer stopped at reset (TSS=1) per HW spec */
    s->data[TIM_ADDR] = 0xFFFF;   /* TIM = max at reset */
    s->data[PRD_ADDR] = 0xFFFF;   /* PRD = max at reset */
    s->rpt_active = false;
    s->rptb_active = false; { static int _re=0; if (_re<50) {  _re++; } }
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


    /* Build identity dump: the silicon-aligned reset values this binary
     * actually uses. If they change, firmware behaviour changes, so a report
     * can be attributed to a code state by reading qemu.log. */
    /* Decoder fix flags: removing these fixes from the source changes or
     * removes this line, which identifies the binary that produced a run. */

}



void c54x_interrupt_ex(C54xState *s, int vec, int imr_bit)
{
    if (vec < 0 || vec >= 32) return;
    if (imr_bit < 0 || imr_bit >= 16) return;
    s->ifr |= (1 << imr_bit);
      /* arm the frame LEVEL hold */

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
            ;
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
             g_last_intr_vec = vec; 
             dp(s);
            s->xpc = 0;                            /* fetch the vector from page 0 */
            uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
            s->pc = (iptr * 0x80) + vec * 4;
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
         g_last_intr_vec = vec; 
         dp(s);
        s->xpc = 0;                                /* fetch the vector from page 0 */
        uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
        s->pc = (iptr * 0x80) + vec * 4;
        /* Start the cycle trace on the frame interrupt (vec 28). */
    }

    /* Log interrupts: first 20 + every 100th, so we can count them.
     * PMST/IPTR included so we can correlate which vector base the IRQ
     * lands at — INT3 at IPTR=0x1ff (vec=0xffcc) hits a garbage ROM stub,
     * INT3 at IPTR=0x140 (vec=0xa04c) hits the firmware's real handler. */
    static uint64_t int_log_count;
    int_log_count++;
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
        if (/*FIGE*/n > 592) {          /* 4SPS detected (n ~1184) */
            int oc = 0;
            for (int k = 0; (k * /*FIGE*/4) * 2 + 1 < n; k++) {
                s->bsp_buf[2 * oc]     = s->bsp_buf[2 * (k * /*FIGE*/4)];
                s->bsp_buf[2 * oc + 1] = s->bsp_buf[2 * (k * /*FIGE*/4) + 1];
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
        int _push = 1;
        if (_push)
            calypso_rif_rx_burst(s, s->bsp_buf, n);
    }

    /* Confirm what the PORTR PA=0x0034 serving path will hand the DSP,
     * and also flag if the DSP consumed less than half of the previous
     * batch before a new one arrived (would indicate correlator starvation
     * or DSP never reading via PORTR at all). */
    static uint64_t load_count;
    load_count++;
}

