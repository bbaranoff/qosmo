/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore); C54x
 * emulation with the support of TI's C54x documentation (SPRU131, SPRU172) and Calypso DSP ROM.
 * Not affiliated with or endorsed by Osmocom or TI.
 */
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

/* Provided by QEMU (calypso_trx.c, calypso_inth.c) or by the c54x_exe shims (src/main.c). */
extern uint32_t calypso_trx_get_fn(void);

int c54x_rapide = 0;

void c54x_cycles_table(C54xState *s, const uint16_t *tab)
{
    s->cyc_tab = tab;
    s->cyc_rpt_suite = false;
}

/* ROM loader */

/* Init / Reset / Interrupts */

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

/* c54x early boot. */
bool g_c54x_early_booted;

void c54x_early_boot(C54xState *s)
{
    return;
}

bool c54x_early_booted(void)
{
    return g_c54x_early_booted;
}

/* Current DSP mission, read from the API RAM: d_task_md, page 0 = data[0x0804], page 1 =
 * data[0x0818]. */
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
    /* First 0x20 words = MMR page → reset-override buffer (applied in c54x_reset). */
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
    s->a = 0; s->b = 0;   /* mode c54x is a clean datasheet reset: A = B = 0. */
    /* Register reset state. */
    memset(s->ar, 0, sizeof(s->ar));
    s->ar[0] = 0x5AAD;  /* silicon value. */
    s->ar[1] = 0x005F;
    s->ar[2] = 0x0813;
    s->ar[3] = 0x0014;
    s->ar[4] = 0x0003;
    s->ar[5] = 0x0014;
    s->t = 0; s->trn = 0;   /* TRN=0; the snapshot has 0xff75, neutral at reset */
    s->sp = 0x1100; s->bk = 0xFFF6;
    /* BRC/RSA/REA = 0, the clean datasheet reset. */
    s->brc = 0; s->rsa = 0; s->rea = 0;
    /* MMR reset values aligned with Calypso silicon (3 FreeCalypso ROM dumps plus the local one). */
    s->st0  = 0x181F;                              /* DP=0x01F per silicon */
    s->st1  = ST1_INTM | ST1_SXM | ST1_XF;         /* 0x2900: INTM=1, SXM=1, XF=1 */
    s->pmst = 0xFFA8;                              /* IPTR=0x1FF, MP_MC=1, OVLY=1, DROM=1 */
    s->imr = 0x52FD;                               /* aligned with the local osmocom dump, post bootloader handshake. */
    s->ifr = 0;
    s->xpc = 0;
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
            s->ifr   = r[0x01];
            s->ar[0] = r[0x10];
            s->brc   = r[0x1a];
            s->rsa   = r[0x1b];
            s->rea   = r[0x1c];
            /* XPC is never overridden: it is a runtime page register, and the reset vector fetch at
             * IPTR*0x80 must come from page 0. */
        } else {
        }
    }
    s->timer_psc = 0;
    s->data[TCR_ADDR] = TCR_TSS;  /* Timer stopped at reset (TSS=1) per HW spec */
    s->data[TIM_ADDR] = 0xFFFF;   /* TIM = max at reset */
    s->data[PRD_ADDR] = 0xFFFF;   /* PRD = max at reset */
    s->rpt_active = false;
    s->rptb_active = false;
    s->idle = false;
    s->running = true;
    s->cycles = 0;
    s->insn_count = 0;
    s->unimpl_count = 0;

    for (int i = 0; i < 0x2780; i++) {
        uint16_t addr = 0x0080 + i;
        uint16_t val = s->prog[0x7080 + i];
        s->data[addr] = val;
        if (s->api_ram &&
            addr >= C54X_API_BASE && addr < C54X_API_BASE + C54X_API_SIZE)
            s->api_ram[addr - C54X_API_BASE] = val;
    }

    /* prog[0xFF80..0xFF83] is left as the legitimate PROM1 mirror (0x56d0, 0x9631, 0xf820, 0xff89
     * from the dump). */

    /* Boot ROM stubs at 0x0000-0x007F. */
    for (int i = 0; i < 0x80; i++)
        s->prog[i] = 0xF4E4;  /* FRET: return-from-far (far call into a stub) */
    s->prog[0x0000] = 0xFC00;  /* RET: pops ret_pc, balances the near CALA to 0 */
    s->prog[0x0001] = 0xFC00;  /* RET: likewise */

    /* Reset vector: IPTR * 0x80 */
    uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
    s->pc = iptr * 0x80;  /* 0xFF80 for default PMST */

    /* Build identity dump: the silicon-aligned reset values this binary actually uses. */

}

void c54x_interrupt_ex(C54xState *s, int vec, int imr_bit)
{
    if (vec < 0 || vec >= 32) return;
    if (imr_bit < 0 || imr_bit >= 16) return;
    s->ifr |= (1 << imr_bit);
      /* arm the frame LEVEL hold */

    bool unmasked = (s->imr & (1 << imr_bit)) != 0;
    if (imr_bit == 5 && !unmasked && calypso_fix_enabled("FIX_BRINT0_UNMASK")) {
        unmasked = true;
    }

    /* SYNC-DISPATCH-PROBE (unconditional, capped). */

    /* Per SPRU131: IDLE exits on ANY interrupt (masked or unmasked). */
    if (s->idle) {
        s->idle = false;
        if (unmasked) {
            /* Service the interrupt: branch to vector */
            c54x_ifr_clear(s, (uint16_t)(1 << imr_bit), "vector-ex");
            s->sp--;
            data_write(s, s->sp, (uint16_t)(s->pc + 1));
            s->sp--;
            data_write(s, s->sp, s->xpc);          /* XPC is always saved */
            s->st1 |= ST1_INTM;
            /* Capture the preempted context; the foreground DP is unchanged. */
             g_last_intr_vec = vec;
            s->xpc = 0;                            /* fetch the vector from page 0 */
            uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
            s->pc = (iptr * 0x80) + vec * 4;
        }
        /* If masked: just wake, advance PC past IDLE */
        if (!unmasked) {
            s->pc++;  /* resume at instruction after IDLE */
        }
    } else if (!(s->st1 & ST1_INTM) && unmasked && s->delay_slots == 0) {
        /* Normal (non-IDLE) interrupt servicing. */
        c54x_ifr_clear(s, (uint16_t)(1 << imr_bit), "vector-ex");
        s->sp--;
        data_write(s, s->sp, (uint16_t)s->pc);
        s->sp--;
        data_write(s, s->sp, s->xpc);              /* XPC is always saved */
        s->st1 |= ST1_INTM;
        /* Capture the preempted context; the foreground DP is unchanged. */
         g_last_intr_vec = vec;
        s->xpc = 0;                                /* fetch the vector from page 0 */
        uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
        s->pc = (iptr * 0x80) + vec * 4;
        /* Start the cycle trace on the frame interrupt (vec 28). */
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

    /* FEED-FP, leg 2 of 2 - OUTPUT. */

    memcpy(s->bsp_buf, samples, n * sizeof(uint16_t));
    s->bsp_len = n;
    s->bsp_pos = 0;

    /* RATE NORMALISATION - a SINGLE decimation point. */
    {
        if (n > 592) {          /* 4SPS detected (n ~1184) */
            int oc = 0;
            for (int k = 0; (k *4) * 2 + 1 < n; k++) {
                s->bsp_buf[2 * oc]     = s->bsp_buf[2 * (k *4)];
                s->bsp_buf[2 * oc + 1] = s->bsp_buf[2 * (k *4) + 1];
                oc++;
            }
            n = oc * 2;                          /* n becomes the 1SPS count */
            s->bsp_len = n;
        }
    }

    calypso_twl3025_apply_phase((int16_t *)s->bsp_buf, n / 2,
                                calypso_trx_get_fn(), 0);

    /* The same burst feeds the RIF receive FIFO, which is the route the DSP firmware actually reads
     * it through (PORTR DRR after seeing SPCR). */
    /* FN GATING - push to the RIF/correlator ONLY the bursts of an FCCH frame during FB
     * acquisition. */
    {
        int _push = 1;
        if (_push)
            calypso_rif_rx_burst(s, s->bsp_buf, n);
    }

}

