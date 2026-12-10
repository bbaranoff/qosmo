/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore); C54x
 * emulation with the support of TI's C54x documentation (SPRU131, SPRU172) and Calypso DSP ROM.
 * Not affiliated with or endorsed by Osmocom or TI.
 */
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
     * re-corrupted the LUT in a loop. */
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

    /* DMA sub-register bank (C54x DMA controller). */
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

    /* McBSP sub-register bank. */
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
        if (s->api_write_cb)
            s->api_write_cb(s->api_write_cb_opaque, woff, val);
    }

    s->data[addr] = val;
}

/* 23-bit program address translation : honors XPC for >=0x8000 (extended program memory / banked
 * area), passes through for <0x8000 (common bank 0). */
inline uint32_t c54x_prog_xlate(const C54xState *s, uint16_t addr16)
{
    /* Only the 0x8000-0xDFFF window is banked by XPC (PROM0/2/3 overlay). */
    if (addr16 >= 0x8000 && (addr16 < 0xE000 || c54x_xpc_haut_banque(s->xpc))) {
        return (((uint32_t)s->xpc << 16) | addr16) & (C54X_PROG_SIZE - 1);
    }
    return addr16;   /* 0x0000-0x7FFF on-chip + 0xE000-0xFFFF PDROM in page 0 (and 3) */
}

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

/* Addressing mode helpers */

/* Canonical C54x circular addressing (SPRU172, tic54x-dis.c): step is +/-1 or +/-AR0, with |step|
 * <= BK. */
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

void c54x_par_postmod(C54xState *s, int ar, int mod)
{
    switch (mod) {
    case 1: s->ar[ar]--; break;
    case 2: s->ar[ar]++; break;
    case 3: s->ar[ar] = c54x_circ_ref(s->ar[ar], +(int16_t)s->ar[0], s->bk); break;
    default: break;
    }
}

/* Bit-reversed (reverse carry) addressing mode 7 = *ARn+0B mode 4 = *ARn-0B */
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
