/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * c54x_mem.c - data and program memory: data_read/write, prog_fetch, overlay.
 *
 * Split out of calypso_c54x.c on 2026-09-18; file map in c54x_internal.h.
 */
#define C54X_MEM_C 1
#include "c54x_internal.h"
#include "hw/arm/calypso/calypso_debug.h"
#include "calypso_bsp.h"

static uint16_t data_read_locked(C54xState *s, uint16_t addr);

uint16_t data_read(C54xState *s, uint16_t addr)
{
    /* Mailbox monitor (CALYPSO_MAILBOX=1): the value as found in memory. Off, the cost is one
     * int load (calypso_mbx_actif) per access. */
    calypso_mbx(MBX_DSP_RD, addr, s->data[addr], 0, s->pc, 0, s->insn_count);
    return data_read_locked(s, addr);
}

static uint16_t data_read_locked(C54xState *s, uint16_t addr)
{
    if (addr == TIM_ADDR) return s->data[TIM_ADDR];
    if (addr == PRD_ADDR) return s->data[PRD_ADDR];
    if (addr == TCR_ADDR) {
        uint16_t tcr = s->data[TCR_ADDR] & ~TCR_PSC_MASK;
        tcr |= (s->timer_psc & 0xF) << TCR_PSC_SHIFT;
        return tcr;
    }
    if (addr < 0x20) {
        switch (addr) {
        case MMR_IMR:  return s->imr;
        case MMR_IFR:
        {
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
    if (addr >= C54X_API_BASE && addr < C54X_API_BASE + C54X_API_SIZE && s->api_ram) {
        return s->api_ram[addr - C54X_API_BASE];
    }
    return s->data[addr];
}

static void data_write_locked(C54xState *s, uint16_t addr, uint16_t val);

/* origin of the last TOA written by the ROM (read by pont.c for its [sb] line) */
int g_toa_grille = -1, g_toa_valeur = 0;

/* a_pm / D_PM from the measured downlink magnitude (CALYPSO_PM_RSSI, default 1), ONLY ONCE THE L1
 * OF THE ROM RUNS (an IDLE executed since the reset): a boot loader such as the osmocom-bb DSP
 * dumper (bl_stage3.S, never idle) uses the whole API RAM as its transfer buffer, and the model
 * would replace six words of every block. */
static bool apm_modele(const C54xState *s, uint16_t addr, uint16_t val, bool rom_ecrit)
{
    if (!rom_ecrit || val != 0) return false;
    if (!((addr >= 0x0834 && addr <= 0x0836) || (addr >= 0x0848 && addr <= 0x084A))) return false;
    /* CHECKSUM task (33): a_pm carries the code version and sum, not a power */
    if ((s->data[0x0804] & 0x7FFF) == 33 || (s->data[0x0818] & 0x7FFF) == 33) return false;
    return true;
}

void data_write(C54xState *s, uint16_t addr, uint16_t val)
{
    const bool rom_ecrit = s->idle_vu;
    if (apm_modele(s, addr, val, rom_ecrit))
        val = calypso_bsp_rssi_apm_suivante(NULL);   /* next window, in order (calypso_bsp.c) */
    if (rom_ecrit && (addr == 0x0831 || addr == 0x0845)) val = calypso_bsp_air_dpm(val);   /* D_PM, realistic air */
    calypso_mbx(MBX_DSP_WR, addr, val, s->data[addr], s->pc, 0, s->insn_count);
    data_write_locked(s, addr, val);
}

static void data_write_locked(C54xState *s, uint16_t addr, uint16_t val)
{
    /* Two TOA producers come out of the same instruction 0x795a, separated by AR2: 0x0cce gives
     * multiples of 48 (a grid), any other pointer fine values. */
    if (addr == 0x08fa && s->pc == 0x795a) {
        g_toa_grille = (s->ar[2] == 0x0cce);
        g_toa_valeur = (int)(int16_t)val;
    }
    /* Word 7 of each 128-word page of 0x9000..0xDFFF: a self-CALA at 0x70c3 cleared DROM and
     * re-corrupted the LUT in a loop. The firmware never legitimately runs with DROM=0: the
     * write is dropped, like silicon. */
    if (addr >= 0x9000 && addr <= 0xDFFF && (addr & 0x7F) == 0x07) {
        return;
    }
    /* Timer registers (0x0024-0x0026) - before the MMR check */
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
        switch (addr) {
        case MMR_IMR:
            /* IMR GUARD OF THE FR CODEC. Right after an uplink FACCH, the PDROM FR encoder can
             * write A through "STL A,*AR3+%" (0xe7ad) with AR3 ~ 0: IMR -> 0, all DSP interrupts
             * masked, voice port stopped, cell lost. The codec never writes the IMR: the write is
             * ignored when it comes from the codec PDROM (0xe000..0xefff, XPC 0). */
            if (s->xpc == 0 && s->pc >= 0xe000 && s->pc <= 0xefff && s->insn_count > 1000000) {
                return;
            }
            s->imr = val; return;
        case MMR_IFR:  s->ifr &= (uint16_t)~val; return;   /* write 1 to clear */
        case MMR_ST0:  s->st0 = val; return;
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
            s->ar[addr - MMR_AR0] = val; return;
        case MMR_SP:
            if (val >= 0x0800 && val < 0x0900) {
                return;
            }
            /* SP GUARD OF THE CODEC. PDROM 0xf15c `st #0x001f, *(0x18)` in direct addressing
             * with DP=0 gives SP=0x001f: DSP gone to 0x00c0 forever. A stack below 0x0060 makes
             * no sense: the write is ignored when it comes from the PDROM (XPC 0). */
            if (val < 0x0060 && s->xpc == 0 && s->pc >= 0xe000 && s->insn_count > 1000000) {
                return;
            }
            s->sp = val;
            return;
        case MMR_BK:   s->bk = val; return;
        case MMR_BRC:  s->brc = val; return;
        case MMR_RSA:  s->rsa = val; return;
        case MMR_REA:  s->rea = val; return;
        case MMR_PMST: s->pmst = val; return;
        case MMR_XPC:  s->xpc = val & 3; return;
        default: return;
        }
    }

    /* DMA sub-register bank (C54x DMA controller).
     * DMSA (0x0054): sets the sub-register address.
     * DMSDI (0x0055): writes sub-register data, auto-increments DMSA.
     * DMSDN (0x0057): writes sub-register data, no auto-increment. */
    if (addr == 0x0054) {
        s->dma_subaddr = val;
        s->data[0x0054] = val;
        return;
    }
    if (addr == 0x0055 || addr == 0x0057) {
        uint16_t sa = s->dma_subaddr;
        if (sa < 24)  /* 6 channels x 4 regs */
            s->dma_subregs[sa] = val;
        s->data[addr] = val;
        if (addr == 0x0055) s->dma_subaddr++;  /* auto-increment */
        return;
    }

    /* McBSP sub-register bank. SPSA (0x0038): sub-address. SPSD (0x0039): sub-data. */
    if (addr == 0x0038 || addr == 0x0039) {
        if (addr == 0x0038) s->spsa = val;
        s->data[addr] = val;
        return;
    }

    /* API RAM (shared with ARM) */
    if (addr >= C54X_API_BASE && addr < C54X_API_BASE + C54X_API_SIZE) {
        uint16_t woff = addr - C54X_API_BASE;
        if (s->api_ram)
            s->api_ram[woff] = val;
        /* Notify the ARM-side mailbox watcher (calypso_trx) so it can pulse IRQ_API, mirror to
         * dsp_ram, and run the d_fb_det hook. */
        if (s->api_write_cb)
            s->api_write_cb(s->api_write_cb_opaque, woff, val);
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


/* Out-of-line definition, kept for the external callers (pont.c); the core
 * goes through the inline copy of c54x_internal.h. */
#undef prog_fetch
uint16_t prog_fetch(C54xState *s, uint16_t pc)
{
    if ((s->pmst & PMST_OVLY) && pc >= C54X_OVLY_BAS && pc < 0x2800)
        return s->data[pc];
    return s->prog[c54x_prog_xlate(s, pc)];
}


uint16_t prog_read(C54xState *s, uint32_t addr)
{
    uint16_t addr16 = addr & 0xFFFF;
    if ((s->pmst & PMST_OVLY) && addr16 >= C54X_OVLY_BAS && addr16 < 0x2800)
        return s->data[addr16];
    return s->prog[c54x_prog_xlate(s, addr16)];
}

void prog_write(C54xState *s, uint32_t addr, uint16_t val)
{
    uint16_t addr16 = addr & 0xFFFF;
    /* PROM1 (0xE000-0xFFFF) is ROM - reject writes */
    if (addr16 >= 0xE000) return;
    if ((s->pmst & PMST_OVLY) && addr16 >= C54X_OVLY_BAS && addr16 < 0x2800)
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


    uint16_t base, masque;
    int idx;

    {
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
    uint16_t r;
    r = c54x_bitrev16(ar);
    r = (uint16_t)(sub ? (r - c54x_bitrev16(ar0)) : (r + c54x_bitrev16(ar0)));
    r = c54x_bitrev16(r);
    return r;
}
