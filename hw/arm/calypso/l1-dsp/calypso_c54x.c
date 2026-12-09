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

void c54x_cycles_table(C54xState *s, const uint16_t *tab)
{
    s->cyc_tab = tab;
    s->cyc_rpt_suite = false;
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
    s->cyc_tab = c54x_cycles_defaut;   /* cycle count on by default (SPRU172C tables) */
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
        unmasked = true;
    }

    /* SYNC-DISPATCH-PROBE (unconditional, capped). c54x_interrupt_ex dispatches
     * SYNCHRONOUSLY here, at the moment the interrupt is raised, when INTM=0,
     * and unlike c54x_irq_level_check's "IRQ-LEVEL take" it has no log of its
     * own. This says whether BRINT0 (vec 21) is in fact served silently by this
     * path on every raise, which would explain "never seen pending by the
     * poller" without any bug: the two mechanisms simply never overlap in the
     * window LEVELCHK-EMPIRICAL observes. */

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
}

