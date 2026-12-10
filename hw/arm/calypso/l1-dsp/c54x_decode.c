/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore); C54x
 * emulation with the support of TI's C54x documentation (SPRU131, SPRU172) and Calypso DSP ROM.
 * Not affiliated with or endorsed by Osmocom or TI.
 */
/*
 * c54x_decode.c - operand decode: resolve_smem/lmem/xmem, condition codes.
 *
 * Split out of calypso_c54x.c on 2026-09-18. File map in c54x_internal.h.
 */
#include "c54x_internal.h"
#include "hw/arm/calypso/calypso_debug.h"

/* MMR operand of LDM / STLM / STM (SPRU131G 5.6 "Memory-mapped register addressing", SPRU172C
 * STM/STLM examples). */
uint16_t resolve_mmr(C54xState *s, uint16_t opcode)
{
    if (!(opcode & 0x80)) return opcode & 0x7F;
    int nar = opcode & 0x07, mod = (opcode >> 3) & 0x0F;
    if ((s->st1 & ST1_CMPT) && nar == 0) nar = arp(s);
    else if (s->st1 & ST1_CMPT)
        s->st0 = (s->st0 & ~ST0_ARP_MASK) | (nar << ST0_ARP_SHIFT);
    uint16_t addr = s->ar[nar] & 0x7F;
    int d = mod == 0x1 ? -1 : mod == 0x2 ? +1 : 0;
    s->ar[nar] = (uint16_t)(addr + d);
    return addr;
}

uint16_t resolve_smem(C54xState *s, uint16_t opcode, bool *indirect)
{
    if (opcode & 0x80) {
        /* Indirect addressing. */
        *indirect = true;
        int mod = (opcode >> 3) & 0x0F;
        int nar = opcode & 0x07;
        int cur_arp = nar;
        /* SPRU172C MAR / SPRU131G 5.5: in compatibility mode (CMPT = 1), an ARx field = AR0
         * designates AR(ARP) and does not modify the ARP (e.g. */
        bool cmpt_ar0 = (s->st1 & ST1_CMPT) && nar == 0;
        if (cmpt_ar0) cur_arp = arp(s);
        uint16_t addr = s->ar[cur_arp];

        /* Post-modify */
        switch (mod) {
        case 0x0: /* ARn */
            break;
        case 0x1: /* ARn- */
            s->ar[cur_arp]--;
            break;
        case 0x2: /* ARn+ */
            s->ar[cur_arp]++;
            break;
        case 0x3: /* +ARn */
            addr = ++s->ar[cur_arp];
            break;
        /* MOD 4-11, canonical C54x order per binutils tic54x-dis.c:506-518: 4=-0B 5=-0 6=+0 7=+0B
         * 8=-% 9=-0% 10=+% 11=+0%. */
        case 0x4: /* ARn-0B - reverse carry */
            s->ar[cur_arp] = c54x_revcarry(s, s->ar[cur_arp], s->ar[0], 1);
            break;
        case 0x5: /* ARn-0 */
            s->ar[cur_arp] -= s->ar[0];
            break;
        case 0x6: /* ARn+0 */
            s->ar[cur_arp] += s->ar[0];
            break;
        case 0x7: /* ARn+0B - reverse carry */
            s->ar[cur_arp] = c54x_revcarry(s, s->ar[cur_arp], s->ar[0], 0);
            break;
        case 0x8: /* ARn-% (circular -1) */
            s->ar[cur_arp] = c54x_circ_ref(s->ar[cur_arp], -1, s->bk);
            break;
        case 0x9: /* ARn-0% (circular -AR0) */
            s->ar[cur_arp] = c54x_circ_ref(s->ar[cur_arp], -(int16_t)s->ar[0], s->bk);
            break;
        case 0xA: /* ARn+% (circular +1) */
            s->ar[cur_arp] = c54x_circ_ref(s->ar[cur_arp], +1, s->bk);
            break;
        case 0xB: /* ARn+0% (circular +AR0) */
            s->ar[cur_arp] = c54x_circ_ref(s->ar[cur_arp], +(int16_t)s->ar[0], s->bk);
            break;
        /* Indirect modes 12..15 use a long-immediate operand from the next program word. */
        case 0xC: /* AR(x)(lk) */
            addr = s->ar[cur_arp] + prog_fetch(s, s->pc + 1);
            s->lk_used = true;
            break;
        case 0xD: /* +AR(x)(lk) */
            s->ar[cur_arp] += prog_fetch(s, s->pc + 1);
            addr = s->ar[cur_arp];
            s->lk_used = true;
            break;
        case 0xE: { /* +AR(x)(lk)% - circular */
            /* Same rule as modes 8-11: c54x_circ_ref (base on a 2^N boundary, index = AR &
             * (2^N-1)). */
            uint16_t lk = prog_fetch(s, s->pc + 1);
            s->ar[cur_arp] = c54x_circ_ref(s->ar[cur_arp], (int16_t)lk, s->bk);
            addr = s->ar[cur_arp];
            s->lk_used = true;
            break;
        }
        case 0xF: /* (lk) - absolute address */
            addr = prog_fetch(s, s->pc + 1);
            s->lk_used = true;
            break;
        }

        /* Update ARP - only in compatibility mode (ST1.CMPT = 1, SPRU131G 5.4.1); with CMPT = 0 the
         * ARP is left alone (manual example MAR *AR3+, ARP stays 0). */
        if ((s->st1 & ST1_CMPT) && !cmpt_ar0)
            s->st0 = (s->st0 & ~ST0_ARP_MASK) | (nar << ST0_ARP_SHIFT);

        return addr;
    } else {
        /* Direct addressing. */
        *indirect = false;
        uint16_t offset = opcode & 0x7F;
        if (s->st1 & ST1_CPL) return (uint16_t)(s->sp + offset);
        return (dp(s) << 7) | offset;
    }
}

/* Resolve an Lmem (long-word, 32-bit) operand for the dual long-word family
 * (DADD/DSUB/DLD/DRSUB/DADST/DSUBT/DSADT, 0x50-0x5F). */
uint16_t resolve_lmem(C54xState *s, uint16_t opcode)
{
    if (!(opcode & 0x80)) {
        /* Direct - dmad pair, no post-mod. */
        uint16_t off = opcode & 0x7F;
        if (s->st1 & ST1_CPL) return (uint16_t)(s->sp + off);
        return (uint16_t)(((s->st0 & ST0_DP_MASK) << 7) | off);
    }
    int mod = (opcode >> 3) & 0x0F;
    int nar = opcode & 0x07;
    uint16_t addr = s->ar[nar];
    switch (mod) {
    case 0x0: break;                                              /* ARn */
    case 0x1: s->ar[nar] -= 2; break;                             /* ARn- */
    case 0x2: s->ar[nar] += 2; break;                             /* ARn+ */
    case 0x3: s->ar[nar] += 2; addr = s->ar[nar]; break;          /* +ARn */
    case 0x4: s->ar[nar] = c54x_revcarry(s, s->ar[nar], s->ar[0], 1); break; /* ARn-0B */
    case 0x5: s->ar[nar] -= s->ar[0]; break;                                 /* ARn-0 */
    case 0x6: s->ar[nar] += s->ar[0]; break;                                 /* ARn+0 */
    case 0x7: s->ar[nar] = c54x_revcarry(s, s->ar[nar], s->ar[0], 0); break; /* ARn+0B */
    case 0x8: s->ar[nar] = c54x_circ_ref(s->ar[nar], -2, s->bk); break;                 /* ARn-% */
    case 0x9: s->ar[nar] = c54x_circ_ref(s->ar[nar], -(int16_t)s->ar[0], s->bk); break; /* ARn-0% */
    case 0xA: s->ar[nar] = c54x_circ_ref(s->ar[nar], +2, s->bk); break;                 /* ARn+% */
    case 0xB: s->ar[nar] = c54x_circ_ref(s->ar[nar], +(int16_t)s->ar[0], s->bk); break; /* ARn+0% */
    case 0xC: addr = (uint16_t)(s->ar[nar] + prog_fetch(s, s->pc + 1)); s->lk_used = true; break;
    case 0xD: s->ar[nar] += prog_fetch(s, s->pc + 1); addr = s->ar[nar]; s->lk_used = true; break;
    case 0xE: { uint16_t lk = prog_fetch(s, s->pc + 1);
                s->ar[nar] = c54x_circ_ref(s->ar[nar], (int16_t)lk, s->bk);
                addr = s->ar[nar]; s->lk_used = true; break; }
    case 0xF: addr = prog_fetch(s, s->pc + 1); s->lk_used = true; break;
    }
    return addr;
}

/* SP ledger for the IRQ push/pop asymmetry diagnostic. */

uint16_t resolve_xmem(C54xState *s, uint16_t op)
{
    uint8_t xmem  = (op >> 4) & 0xF;
    int     xar   = (xmem & 0x3) + 2;
    int     xmod  = (xmem & 0xC) >> 2;
    uint16_t addr = s->ar[xar];
    switch (xmod) {
    case 0: break;
    case 1: s->ar[xar] = addr - 1; break;
    case 2: s->ar[xar] = addr + 1; break;
    case 3: s->ar[xar] = c54x_circ_ref(addr, +(int16_t)s->ar[0], s->bk); break; /* AR+0%, circular modulo BK (BK=0 -> linear) */
    }
    return addr;
}

/* PC ring buffer for the pre-IDLE trace. */

bool c54x_cond_true(C54xState *s, uint8_t cc)
{
    if (cc == 0x00) return true;                       /* UNC */
    if (cc & 0x40) {                                   /* CC1 : test accu */
        int64_t acc = (cc & 0x08) ? sext40(s->b) : sext40(s->a);
        /* ST0: OVA bit 10, OVB bit 9 (SPRU131G 4-3); bit 8 belongs to DP */
        bool ov = (cc & 0x08) ? !!(s->st0 & ST0_OVB) : !!(s->st0 & ST0_OVA);
        /* OVA/OVB are cleared once a conditional tests them (SPRU131G 4-12) */
        if ((cc & 0x70) == 0x70) { s->st0 &= (cc & 0x08) ? ~ST0_OVB : ~ST0_OVA; return ov; }    /* AOV/BOV */
        if ((cc & 0x70) == 0x60) { s->st0 &= (cc & 0x08) ? ~ST0_OVB : ~ST0_OVA; return !ov; }   /* ANOV/BNOV */
        switch (cc & 0x07) {
        case 0x05: return acc == 0;
        case 0x04: return acc != 0;                    /* NEQ */
        case 0x03: return acc <  0;
        case 0x07: return acc <= 0;                    /* LEQ */
        case 0x06: return acc >  0;
        case 0x02: return acc >= 0;                    /* GEQ */
        default:   return true;
        }
    }
    bool r = true;
    if ((cc & 0x30) == 0x30) r = r &&  (s->st0 & ST0_TC);
    if ((cc & 0x30) == 0x20) r = r && !(s->st0 & ST0_TC);
    if ((cc & 0x0C) == 0x0C) r = r &&  (s->st0 & ST0_C);
    if ((cc & 0x0C) == 0x08) r = r && !(s->st0 & ST0_C);
    if ((cc & 0x03) == 0x03) r = false;
    return r;
}

/* IFR-CLEAR-WHO: name every site that clears an IFR bit. */
void c54x_ifr_clear(C54xState *s, uint16_t mask, const char *site)
{
    uint16_t before = s->ifr;
    s->ifr &= (uint16_t)~mask;
    uint16_t perdus = (uint16_t)(before & ~s->ifr & s->imr);   /* unmasked bits only */
    if (!perdus) {
        return;
    }
    for (int b = 0; b < 16; b++) {
        if (!(perdus & (1u << b))) {
            continue;
        }
        /* bit 5 = BRINT0 (I/Q delivery by the BSP) and bit 12 = frame are the two bits of interest:
         * log the first 20 of each, then periodically. */
    }
}

