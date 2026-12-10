/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore); C54x
 * emulation with the support of TI's C54x documentation (SPRU131, SPRU172) and Calypso DSP ROM.
 * Not affiliated with or endorsed by Osmocom or TI.
 */
/*
 * c54x_exec.c - execution core: c54x_exec_one and its instruction families.
 *
 * Split out of calypso_c54x.c on 2026-09-18 (one file per role).
 * File map in c54x_internal.h.
 */
#include "c54x_internal.h"
#include "calypso_a5.h"
#include "hw/arm/calypso/calypso_debug.h"

/* 0xF4xx source/destination selectors: bit 9 = src, bit 8 = dst (TI SPRU172C). */
int g_tc_fiable;

static uint16_t c54x_banz_value(uint16_t op, uint16_t pre, uint16_t ea)
{
    if (((op & 0x80) != 0) && ((op >> 3) & 0x0F) >= 0xC) return ea;
    return pre;
}

static void c54x_far_push(C54xState *s, uint16_t ret_pc)
{
    s->sp = (s->sp - 1) & 0xFFFF; data_write(s, s->sp, ret_pc);
    s->sp = (s->sp - 1) & 0xFFFF; data_write(s, s->sp, s->xpc);
}

static void norm_tc(C54xState *s, int bit39, int bit38)
{
    return;
}

static inline void c54x_f4_srcdst(uint16_t op, int *src, int *dst)
{
    *src = (op >> 9) & 1;
    *dst = (op >> 8) & 1;
}

static inline int64_t st_sat(const C54xState *s, int64_t v)
{
    if (!(s->pmst & PMST_SST)) return v;
    v = sext40(v);
    if (s->st1 & ST1_SXM) {
        if (v > 0x7FFFFFFFLL) return 0x7FFFFFFFLL;
        if (v < -0x80000000LL) return -0x80000000LL;
        return v;
    }
    uint64_t u = (uint64_t)v & 0xFFFFFFFFFFULL;
    return u > 0xFFFFFFFFULL ? 0xFFFFFFFFLL : (int64_t)u;
}

/* NEG/ABS overflow, SPRU172C (NEG, ABS): "Affected by OVM, affects OVdst". */
static inline void c54x_neg_abs_ovf(C54xState *s, int dst, int64_t r)
{
    int64_t *acc = dst ? &s->b : &s->a;
    *acc = sext40(r);
    if (((s->st1 & ST1_C16) != 0)) return;
    if (r > 0x7FFFFFFFLL || r < -0x80000000LL) {
        s->st0 |= dst ? ST0_OVB : ST0_OVA;
        if (s->st1 & ST1_OVM) *acc = (r < 0) ? -0x80000000LL : 0x7FFFFFFFLL;
    }
}

static int c54x_mac_ancien(void)
{
    static int v = -1;
    if (v < 0) {
        const char *e =NULL, *n ="1";
        v = (e && *e == '1') ? 1 : (n && *n == '0') ? 1 : 0;
    }
    return v;
}
/* SPRU172C MACA/MASA/MPYA : « A(32-16) is used as a 17-bit operand for the multiplier ». */
static inline int64_t c54x_ahi17(const C54xState *s)
{
    int64_t h = (s->a >> 16) & 0x1FFFF;
    return (h & 0x10000) ? h - 0x20000 : h;
}
static int c54x_mac_bit_family(C54xState *s, uint16_t op, int consumed)
{
            /* MAC/MAS family Smem,SRC (0x28xx..0x2Fxx, mask FE00, 1 word). */
            /* binutils : mac 0x2800/0xFE00, macr 0x2A00/0xFE00 (mas 0x2C00, masr 0x2E00). */
            if ((op & (c54x_mac_ancien() ? 0xFC00 : 0xFE00)) == 0x2800) {
                int mac_sub = (op >> 9) & 1;       /* 0=add, 1=subtract */
                int mac_rnd = (op >> 8) & 0;
                (void)mac_rnd;
                bool mac_ind;
                uint16_t mac_addr = resolve_smem(s, op, &mac_ind);
                int16_t mac_mem = (int16_t)data_read(s, mac_addr);
                /* 17 x 17 product on 64 bits: in fractional mode 8000h x 8000h is +2^31, which an
                 * int32 turned into -2^31 (SPRU131G 4-19). */
                int64_t mac_prod = (int64_t)(int16_t)s->t * (int64_t)mac_mem;
                if (s->st1 & ST1_FRCT) mac_prod <<= 1;
                if ((s->pmst & PMST_SMUL) && (s->st1 & ST1_OVM) && (s->st1 & ST1_FRCT) && mac_prod == 0x80000000LL)
                    mac_prod = 0x7FFFFFFFLL;
                /* 0x2800/FE00 encoding per tic54x-opc.c: bits 15..9 op family (mac/mas/macr/masr),
                 * bit 8 SRC (0=A, 1=B), bits 7..0 Smem. */
                int mac_dst = (op >> 8) & 1;
                int64_t *mac_acc = mac_dst ? &s->b : &s->a;
                int64_t mac_term = mac_prod;
                if (mac_sub) mac_term = -mac_term;
                int64_t mac_new = sext40((*mac_acc + mac_term) & 0xFFFFFFFFFFULL);
                *mac_acc = mac_new;
                return (int)(consumed + s->lk_used);
            }
            /* MACR/MASR (mask FE00, base 0x2A00/0x2E00): MAC/MAS plus the +0x8000 round, low half
             * cleared. */
            if ((op & 0xFE00) == 0x2A00 || (op & 0xFE00) == 0x2E00) {
                int macr_sub = ((op & 0xFE00) == 0x2E00) ? 1 : 0;
                bool macr_ind;
                uint16_t macr_addr = resolve_smem(s, op, &macr_ind);
                int16_t macr_mem = (int16_t)data_read(s, macr_addr);
                int64_t macr_prod = (int64_t)(int16_t)s->t * (int64_t)macr_mem;
                if (s->st1 & ST1_FRCT) macr_prod <<= 1;
                if ((s->pmst & PMST_SMUL) && (s->st1 & ST1_OVM) && (s->st1 & ST1_FRCT) && macr_prod == 0x80000000LL)
                    macr_prod = 0x7FFFFFFFLL;
                int macr_dst = (op >> 8) & 1;
                int64_t *macr_acc = macr_dst ? &s->b : &s->a;
                if (c54x_mac_ancien()) {
                    macr_prod = (int64_t)(int32_t)((macr_prod + 0x8000) & ~0xFFFFLL);
                    *macr_acc = sext40((*macr_acc + (macr_sub ? -macr_prod : macr_prod)) & 0xFFFFFFFFFFULL);
                } else {   /* SPRU172C MACR/MASR : dst = rnd(src +/- T*Smem) -- the RESULT is rounded */
                    int64_t r = *macr_acc + (macr_sub ? -macr_prod : macr_prod);
                    *macr_acc = sext40((r + 0x8000) & ~0xFFFFLL);
                }
                return (int)(consumed + s->lk_used);
            }

            /* 0x3500 MACA Smem[,B] (mask FF00, 1 word): B = B + A.hi * data[Smem]. */
            if ((op & 0xFF00) == 0x3500) {
                bool maca_ind;
                uint16_t maca_addr = resolve_smem(s, op, &maca_ind);
                int16_t maca_mem = (int16_t)data_read(s, maca_addr);
                int64_t maca_ahi = c54x_mac_ancien() ? (int16_t)((s->a >> 16) & 0xFFFF) : c54x_ahi17(s);
                int64_t maca_prod = maca_ahi * (int64_t)maca_mem;
                if (s->st1 & ST1_FRCT) maca_prod <<= 1;
                if (c54x_mac_ancien()) maca_prod = (int32_t)maca_prod;
                s->b = sext40((s->b + maca_prod) & 0xFFFFFFFFFFULL);
                s->t = (uint16_t)maca_mem;      /* SPRU172C: MACA Smem also loads T */
                return (int)(consumed + s->lk_used);
            }

            /* 0x3300 MASA Smem[,B] (mask FF00, 1 word): B = B - A.hi * data[Smem]. */
            if ((op & 0xFF00) == 0x3300) {
                bool masa_ind;
                uint16_t masa_addr = resolve_smem(s, op, &masa_ind);
                int16_t masa_mem = (int16_t)data_read(s, masa_addr);
                int64_t masa_ahi = c54x_mac_ancien() ? (int16_t)((s->a >> 16) & 0xFFFF) : c54x_ahi17(s);
                int64_t masa_prod = masa_ahi * (int64_t)masa_mem;
                if (s->st1 & ST1_FRCT) masa_prod <<= 1;
                if (c54x_mac_ancien()) masa_prod = (int32_t)masa_prod;
                s->b = sext40((s->b - masa_prod) & 0xFFFFFFFFFFULL);
                s->t = (uint16_t)masa_mem;      /* SPRU172C: MASA Smem also loads T */
                return (int)(consumed + s->lk_used);
            }

            /* 0x3700 MACAR Smem[,B] (mask FF00, 1 word): MACA plus round. */
            if ((op & 0xFF00) == 0x3700) {
                bool macar_ind;
                uint16_t macar_addr = resolve_smem(s, op, &macar_ind);
                int16_t macar_mem = (int16_t)data_read(s, macar_addr);
                if (c54x_mac_ancien()) {
                    int16_t macar_ahi = (int16_t)((s->a >> 16) & 0xFFFF);
                    int32_t macar_prod = (int32_t)macar_ahi * (int32_t)macar_mem;
                    if (s->st1 & ST1_FRCT) macar_prod <<= 1;
                    macar_prod += 0x8000;
                    macar_prod &= ~0xFFFF;
                    s->b = sext40((s->b + (int64_t)(int32_t)macar_prod) & 0xFFFFFFFFFFULL);
                } else {   /* SPRU172C MACAR : B = rnd(B + Smem * A(32-16)) -- the RESULT is rounded */
                    int64_t macar_prod = c54x_ahi17(s) * (int64_t)macar_mem;
                    if (s->st1 & ST1_FRCT) macar_prod <<= 1;
                    s->b = sext40((s->b + macar_prod + 0x8000) & ~0xFFFFLL);
                }
                s->t = (uint16_t)macar_mem;     /* SPRU172C: MACAR Smem also loads T */
                return (int)(consumed + s->lk_used);
            }

            /* 0x3100 MPYA Smem (mask FF00, 1 word): B = A.hi * data[Smem]. */
            if ((op & 0xFF00) == 0x3100) {
                bool mpya_ind;
                uint16_t mpya_addr = resolve_smem(s, op, &mpya_ind);
                int16_t mpya_mem = (int16_t)data_read(s, mpya_addr);
                int64_t mpya_ahi = c54x_mac_ancien() ? (int16_t)((s->a >> 16) & 0xFFFF) : c54x_ahi17(s);
                int64_t mpya_prod = mpya_ahi * (int64_t)mpya_mem;
                if (s->st1 & ST1_FRCT) mpya_prod <<= 1;
                if (c54x_mac_ancien()) mpya_prod = (int32_t)mpya_prod;
                s->b = sext40(mpya_prod);
                s->t = (uint16_t)mpya_mem;      /* SPRU172C: MPYA Smem also loads T */
                return (int)(consumed + s->lk_used);
            }

            if ((op & 0xFE00) == 0x2000) {
                bool mp_ind;
                uint16_t mp_addr = resolve_smem(s, op, &mp_ind);
                int16_t  mp_v = (int16_t)data_read(s, mp_addr);
                int64_t  mp_p = (int64_t)(int16_t)s->t * (int64_t)mp_v;
                if (s->st1 & ST1_FRCT) mp_p <<= 1;
                if ((op >> 8) & 1) s->b = sext40(mp_p);
                else               s->a = sext40(mp_p);
                return (int)(consumed + s->lk_used);
            }
            if ((op & 0xFF00) == 0x4C00) {
                bool lt_ind;
                uint16_t lt_addr = resolve_smem(s, op, &lt_ind);
                uint16_t lt_v = data_read(s, lt_addr);
                s->t = lt_v;
                data_write(s, (uint16_t)(lt_addr + 1), lt_v);  /* delay insertion */
                return (int)(consumed + s->lk_used);
            }

            /* 0x3000 LD Smem,T (mask FF00, 1 word): T = data[Smem]. */
            if ((op & 0xFF00) == 0x3000) {
                bool ldt_ind;
                uint16_t ldt_addr = resolve_smem(s, op, &ldt_ind);
                s->t = data_read(s, ldt_addr);
                return (int)(consumed + s->lk_used);
            }

            /* 0x3200 LD Smem,ASM (mask FF00, 1 word): ASM = data[Smem] & 0x1F. */
            if ((op & 0xFF00) == 0x3200) {
                bool ldasm_ind;
                uint16_t ldasm_addr = resolve_smem(s, op, &ldasm_ind);
                uint16_t ldasm_v = data_read(s, ldasm_addr) & ST1_ASM_MASK;
                s->st1 = (s->st1 & ~ST1_ASM_MASK) | ldasm_v;
                return (int)(consumed + s->lk_used);
            }

    return -1;
}

/* Carry of the 40-bit adder, SPRU172C: ADD sets C on a carry out of the accumulator, SUB (A + ~B +
 * 1) resets C on a borrow. */
static inline void c54x_carry_add40(C54xState *s, int64_t a, int64_t b)
{
    uint64_t ua = (uint64_t)a & 0xFFFFFFFFFFULL, ub = (uint64_t)b & 0xFFFFFFFFFFULL;
    if (((ua + ub) >> 40) & 1) s->st0 |= ST0_C; else s->st0 &= ~ST0_C;
}
static inline void c54x_carry_sub40(C54xState *s, int64_t a, int64_t b)
{
    uint64_t ua = (uint64_t)a & 0xFFFFFFFFFFULL, ub = (uint64_t)b & 0xFFFFFFFFFFULL;
    if (ua >= ub) s->st0 |= ST0_C; else s->st0 &= ~ST0_C;
}

static void c54x_sfta_exec(C54xState *s, uint16_t op)
{
    int src, dst;
    c54x_f4_srcdst(op, &src, &dst);
    int shift = op & 0x1F;
    if (shift > 15) shift -= 32;
    int64_t sv = sext40(src ? s->b : s->a);

    /* left shift: C = the last bit shifted out of the 40-bit accumulator, src(40 - SHIFT) - the
     * SFTL rule (src(31-(SHIFT-1)), i.e. */
    int cbit = (shift < 0) ? (int)((sv >> ((-shift) - 1)) & 1)
             : (shift > 0) ? (int)((sv >> (40 - shift)) & 1) : ((s->st0 & ST0_C) ? 1 : 0);
    if (cbit) s->st0 |= ST0_C;
    else      s->st0 &= ~ST0_C;

    if (shift >= 0) {
        sv <<= shift;
    } else if (!(s->st1 & ST1_SXM)) {
        sv = (int64_t)(((uint64_t)sv & 0xFFFFFFFFFFULL) >> (-shift));
    } else {
        sv >>= (-shift);
    }
    if (dst) s->b = sext40(sv);
    else     s->a = sext40(sv);
}

static inline uint16_t c54x_carry_in(C54xState *s)
{
    return (s->st0 & ST0_C) ? 1 : 0;
}

/* SFTL src, SHIFT [, dst] — SPRU172C 4-158. */
static void c54x_sftl_exec(C54xState *s, uint16_t op)
{
    int src, dst;
    c54x_f4_srcdst(op, &src, &dst);
    int shift = op & 0x1F;
    if (shift > 15) shift -= 32;
    uint32_t v = (uint32_t)((src ? s->b : s->a) & 0xFFFFFFFFULL);
    uint32_t r; int c;
    if (shift < 0)      { c = (v >> (-shift - 1)) & 1; r = v >> (-shift); }
    else if (shift == 0){ c = 0;                        r = v; }
    else                { c = (v >> (32 - shift)) & 1;  r = v << shift; }
    if (c) s->st0 |= ST0_C; else s->st0 &= ~ST0_C;
    if (dst) s->b = (int64_t)r; else s->a = (int64_t)r;
}

static inline int64_t c54x_logic_shifted(int64_t acc, int shift)
{
    const uint64_t M = 0xFFFFFFFFFFULL;
    uint64_t v = (uint64_t)acc & M;
    uint64_t r = (shift >= 0) ? ((shift >= 40) ? 0 : (v << shift) & M) : ((-shift >= 40) ? 0 : v >> (-shift));
    return (int64_t)r;
}
static inline int64_t c54x_logic_result(int64_t r) { return r; }

static inline int64_t c54x_smem16_shifted(C54xState *s, uint16_t w)
{
    int64_t v =((s->st1 & ST1_SXM) != 0) ? (int64_t)(int16_t)w : (int64_t)(uint16_t)w;
    return v << 16;
}

bool calypso_fix_enabled(const char *name)
{
    static char buf[1024];
    static int  init = 0;
    if (!init) {
        snprintf(buf, sizeof(buf), "%s",NULL ?NULL : "");
        init = 1;
    }
    if (!buf[0]) return false;
    if (strcmp(buf, "all") == 0) return true;
    size_t n = strlen(name);
    const char *p = buf;
    while ((p = strstr(p, name)) != NULL) {
        char before = (p == buf) ? ',' : p[-1];
        char after  = p[n];
        if ((before == ',' || before == ' ') &&
            (after == '\0' || after == ',' || after == ' '))
            return true;
        p += n;
    }
    return false;
}

/* CAL000 §5.1: the DSP timer is TINT = IMR bit 3 = vector 19, not vec20/bit4 (RINT, SPI receive). */
void c54x_fire_tint(C54xState *s)
{
    c54x_interrupt_ex(s, C54X_IT_TINT_VEC, C54X_IT_TINT_BIT);
}

/* op: the word at s->pc, already fetched by the caller (c54x_run). */
static inline __attribute__((always_inline)) int c54x_exec_one_op(C54xState *s, uint16_t op)
{
    if (c54x_irq_level_check(s)) {
        return 1;   /* per-instruction IRQ vectoring consumed this step */
    }
       /* -1 = off; 0..3 = forced XPC */
    uint16_t op2;
    bool ind;
    uint16_t addr;
    int consumed = 1;
    s->lk_used = false;  /* reset before each instruction */

    uint8_t hi4 = (op >> 12) & 0xF;
    uint8_t hi8 = (op >> 8) & 0xFF;

    /* High bytes that one of the overrides below can match (every test there is on the high byte):
     * the other opcodes go straight past the block. */
    static const uint8_t surcharge_possible[256] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,0,0,0,0,1,1,0,0,0,0,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,1,0,0,0,0,0,0,1,1,1,0,1,1,1,1,0,0,0,0,0,0,1,1,0,0,0,0,1,1,0,0,1,1,1,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
    if (surcharge_possible[hi8])
    {
        if ((op & 0xFE00) == 0x9400) {
            uint16_t a = resolve_xmem(s, op);
            uint16_t v = data_read(s, a);
            int shft = op & 0xF, d = (op >> 8) & 1;
            int64_t x = (s->st1 & ST1_SXM) ? (int64_t)(int16_t)v : (int64_t)(uint16_t)v;
            x <<= shft;
            if (d) s->b = sext40(x); else s->a = sext40(x);
            return 1;
        }
        if ((op & 0xFF00) == 0x9600) {
            uint16_t a = resolve_xmem(s, op);
            uint16_t v = data_read(s, a);
            int bitc = op & 0xF;
            if ((v >> (15 - bitc)) & 1) s->st0 |= ST0_TC; else s->st0 &= ~ST0_TC;
            return 1;
        }
        if ((op & 0xFE00) == 0xA200) {
            uint16_t xa = resolve_xmem(s, op);
            uint8_t ym = op & 0xF; int yar = (ym & 3) + 2, ymod = (ym & 0xC) >> 2;
            uint16_t ya = s->ar[yar];
            switch (ymod) {
            case 1: s->ar[yar] = ya - 1; break;
            case 2: s->ar[yar] = ya + 1; break;
            case 3: s->ar[yar] = c54x_circ_ref(ya, +(int16_t)s->ar[0], s->bk); break;
            default: break;
            }
            int64_t xv = (int16_t)data_read(s, xa), yv = (int16_t)data_read(s, ya);
            int64_t r = (xv - yv) << 16;
            if ((op >> 8) & 1) s->b = sext40(r); else s->a = sext40(r);
            return 1;
        }
        if (((op & 0xFE00) == 0xA800 || (op & 0xFE00) == 0xAC00 || (op & 0xFE00) == 0xAE00)
            && calypso_fix_enabled("FIX_LD_PARALLEL")) {
            uint16_t a = resolve_xmem(s, op);
            uint16_t v = data_read(s, a);
            int64_t x = (s->st1 & ST1_SXM) ? (int64_t)(int16_t)v : (int64_t)(uint16_t)v;
            if ((op >> 8) & 1) s->b = sext40(x << 16); else s->a = sext40(x << 16);
            return 1;
        }

        /* LDM MMR,dst — binutils { "ldm", 1,2,2, 0x4800, 0xFE00, {OP_MMR,OP_DST} }. */
        if ((op & 0xFE00) == 0x4800) {
            int mmr = resolve_mmr(s, op);   /* direct or *ARx / *ARx- / *ARx+ */
            uint16_t v = data_read(s, mmr);
            if ((op >> 8) & 1) s->b = (int64_t)(uint16_t)v; else s->a = (int64_t)(uint16_t)v;
            return 1 + s->lk_used;
        }
        /* DST src,Lmem — binutils { "dst", 1,2,2, 0x4E00, 0xFE00, {OP_SRC1,OP_Lmem} }. */
        if ((op & 0xFE00) == 0x4E00) {
            int src = (op >> 8) & 1;
            int64_t v = src ? s->b : s->a;
            uint16_t a = resolve_lmem(s, op);
            v = st_sat(s, v);
            data_write(s, a,                 (uint16_t)((v >> 16) & 0xFFFF));
            data_write(s, (uint16_t)(a ^ 1), (uint16_t)(v & 0xFFFF));
            return 1 + s->lk_used;
        }
        /* STL/STH src,SHFT,Xmem — binutils { "stl"/"sth", 1,.., 0x9800/0x9A00, 0xFE00,
         * {OP_SRC1,OP_SHFT,OP_Xmem} }. */
        if ((op & 0xFE00) == 0x9800 || (op & 0xFE00) == 0x9A00) {
            uint16_t a = resolve_xmem(s, op);
            int shft = op & 0xF;
            int src = (op >> 8) & 1;
            int64_t v = src ? s->b : s->a;
            v <<= shft;
            uint16_t w = ((op & 0xFE00) == 0x9A00) ? (uint16_t)((v >> 16) & 0xFFFF)
                                                   : (uint16_t)(v & 0xFFFF);
            data_write(s, a, w);
            return 1;
        }
        /* SUB Smem,16,src[,dst] — binutils { "sub", 1,.., 0x4000, 0xFC00,
         * {OP_Smem,OP_16,OP_SRC,OPT|OP_DST} }. */
        if ((op & 0xFC00) == 0x4000) {
            bool ind2; uint16_t a = resolve_smem(s, op, &ind2);
            uint16_t v = data_read(s, a);
            int srcb = (op >> 9) & 1, dstb = (op >> 8) & 1;
            int64_t sv = srcb ? s->b : s->a;
            int64_t r  = sv - c54x_smem16_shifted(s, v);
            if (dstb) s->b = sext40(r); else s->a = sext40(r);
            return 1 + s->lk_used;
        }
        if ((op & 0xFF00) == 0x8500) {
            bool ind2; uint16_t a = resolve_smem(s, op, &ind2);
            int shift = asm_shift(s);
            int64_t v = s->b;
            if (shift >= 0) v <<= shift; else v >>= (-shift);
            v = st_sat(s, v);
            data_write(s, a, (uint16_t)(v & 0xFFFF));
            return 1 + s->lk_used;
        }
        if ((op & 0xFF00) == 0x8D00) {
            bool ind2; uint16_t a = resolve_smem(s, op, &ind2);
            data_write(s, a, s->trn);
            return 1 + s->lk_used;
        }
    }

    switch (hi4) {
    case 0xF:
        /* 0xF --- large group: branches, misc, short immediates */
        if (op == 0xF495) return consumed + s->lk_used;  /* NOP */

        if (hi8 == 0xFD || hi8 == 0xFF) {
            int n_insns = (hi8 == 0xFF) ? 2 : 1;
            uint8_t cc = op & 0xFF;
            bool cond = false;
            /* Evaluate condition code per SPRU172C condition table */
            /* Conditions can be combined (OR'd bits), but common single conditions: */
            if (cc == 0x00)      cond = true;                          /* UNC */
            else if (cc == 0x0C) cond = (s->st0 & ST0_C) != 0;
            else if (cc == 0x08) cond = !(s->st0 & ST0_C);
            else if (cc == 0x30) cond = (s->st0 & ST0_TC) != 0;
            else if (cc == 0x20) cond = !(s->st0 & ST0_TC);           /* NTC */
            else if (cc == 0x45) cond = (sext40(s->a) == 0);          /* AEQ */
            else if (cc == 0x44) cond = (sext40(s->a) != 0);          /* ANEQ */
            else if (cc == 0x46) cond = (sext40(s->a) > 0);           /* AGT */
            else if (cc == 0x42) cond = (sext40(s->a) >= 0);          /* AGEQ */
            else if (cc == 0x43) cond = (sext40(s->a) < 0);           /* ALT */
            else if (cc == 0x47) cond = (sext40(s->a) <= 0);          /* ALEQ */
            else if (cc == 0x4D) cond = (sext40(s->b) == 0);          /* BEQ */
            else if (cc == 0x4C) cond = (sext40(s->b) != 0);          /* BNEQ */
            else if (cc == 0x4E) cond = (sext40(s->b) > 0);           /* BGT */
            else if (cc == 0x4A) cond = (sext40(s->b) >= 0);          /* BGEQ */
            else if (cc == 0x4B) cond = (sext40(s->b) < 0);           /* BLT */
            else if (cc == 0x4F) cond = (sext40(s->b) <= 0);          /* BLEQ */
            else if (cc == 0x70) { cond = (s->st0 & ST0_OVA) != 0; s->st0 &= ~ST0_OVA; }    /* AOV, cleared once tested */
            else if (cc == 0x60) { cond = !(s->st0 & ST0_OVA);       s->st0 &= ~ST0_OVA; }    /* ANOV */
            else if (cc == 0x78) { cond = (s->st0 & ST0_OVB) != 0; s->st0 &= ~ST0_OVB; }    /* BOV */
            else if (cc == 0x68) { cond = !(s->st0 & ST0_OVB);       s->st0 &= ~ST0_OVB; }    /* BNOV */
            else {
                /* Combined conditions: OR the individual condition bits */
                cond = false;
                if (cc & 0x0C) cond |= ((cc & 0x04) ? (s->st0 & ST0_C) != 0 : !(s->st0 & ST0_C));
                if (cc & 0x30) cond |= ((cc & 0x10) ? (s->st0 & ST0_TC) != 0 : !(s->st0 & ST0_TC));
                if (cc & 0x40) {
                    int64_t acc = (cc & 0x08) ? s->b : s->a;
                    int c3 = cc & 0x07;
                    switch (c3) {
                    case 0x5: cond |= (sext40(acc) == 0); break;
                    case 0x4: cond |= (sext40(acc) != 0); break;
                    case 0x6: cond |= (sext40(acc) > 0); break;
                    case 0x2: cond |= (sext40(acc) >= 0); break;
                    case 0x3: cond |= (sext40(acc) < 0); break;
                    case 0x7: cond |= (sext40(acc) <= 0); break;
                    default: cond = true; break;
                    }
                }
                if (cc & 0x70 && !(cc & 0x40)) {
                    if (cc & 0x08) cond |= (s->st0 & ST0_OVB) != 0;
                    else           cond |= (s->st0 & ST0_OVA) != 0;
                }
            }
            if (!cond) {
                /* Skip n instructions — count consumed words for skipped insns */
                /* Each skipped insn is 1 word (simplified — multi-word insns rare after XC) */
                return 1 + n_insns;
            }
            return consumed + s->lk_used;  /* condition true: just advance past XC, execute next normally */
        }

        /* F4E2 = BACC A, F5E2 = BACC B (per tic54x-opc.c, mask 0xFEFF) */
        /* F4E3 = CALA A, F5E3 = CALA B — push next-PC, jump to acc low 16 bits */
        if (op == 0xF4E2 || op == 0xF5E2 || op == 0xF4E3 || op == 0xF5E3) {
            int is_b = (op & 0x0100) != 0;
            int is_call = (op & 1) != 0;
            uint16_t tgt = (uint16_t)((is_b ? s->b : s->a) & 0xFFFF);
            uint16_t src_pc = s->pc;
            if (is_call && src_pc == 0xbc36) {
                bool hors_rom = tgt < 0x7000;
                if ((hors_rom != 0)) {
                    uint16_t sortie = s->prog[0xbc33];
                    s->pc = sortie;
                    return 0;
                }
            }
            /* When OVLY=1 and src_pc in [0x80, 0x2800], the executed opcode comes from data[]
             * (DARAM), not prog[]. */
            if (is_call) {
                uint16_t ret_pc = src_pc + 1;
                s->sp = (s->sp - 1) & 0xFFFF;
                data_write(s, s->sp, ret_pc);
            }
            s->pc = tgt;
            return 0;
        }
        if (op == 0xF4E6 || op == 0xF4E7 || op == 0xF5E6 || op == 0xF5E7) {
            int is_b    = (op & 0x0100) != 0;
            int is_call = (op & 1) != 0;
            int64_t acc = is_b ? s->b : s->a;
            uint16_t tgt     = (uint16_t)(acc & 0xFFFF);
            uint8_t  new_xpc = (uint8_t)((acc >> 16) & 0xFF);
            if (new_xpc > 3) new_xpc &= 3;
            if (is_call) {
                /* FCALA: return PC+1 and XPC, frame order per c54x_far_push. */
                c54x_far_push(s, (uint16_t)(s->pc + 1));
            }
            s->xpc = new_xpc;
            s->pc  = tgt;
            return 0;
        }
        if (op == 0xF49B) {
            s->pc = data_read(s, s->sp);
            s->sp = (s->sp + 1) & 0xFFFF;
            s->st1 &= ~ST1_INTM;
            return 0;
        }
        if (op >= 0xF4E0 && op <= 0xF4FF &&
            op != 0xF4E1 && op != 0xF4E4 && op != 0xF4E5 && op != 0xF4EB) {
            return consumed + s->lk_used;
        }
        /* F4EB = RETE (return from interrupt). */
        if (op == 0xF4EB) {
            uint16_t top = data_read(s, s->sp);
            if (top <= 3) {
                s->xpc = top & 3; s->sp++;
            }
            uint16_t ra = data_read(s, s->sp); s->sp++;   /* pop PC */
            s->st1 &= ~ST1_INTM;

                if (g_vec28_tracing) {
                    g_vec28_trace_pops++;
                    if (s->sp >= (uint16_t)(g_vec28_sp_entry + 2)) {
                        g_vec28_tracing = false;
                    }
                }
            s->pc = ra; return 0;
        }
        /* 0xF4E4 = FRET (far return). */
        if (op == 0xF4E4 || op == 0xF4E5) {
            /* F4E5 = FRETE: same pop, plus 0 -> INTM (SPRU172C). */
            uint16_t ra, nx;
            nx = data_read(s, s->sp); s->sp++;   /* TOS -> XPC */
            ra = data_read(s, s->sp); s->sp++;   /* TOS -> PC */
            if (op == 0xF4E5) s->st1 &= ~ST1_INTM;
                if (g_vec28_tracing) {
                    g_vec28_trace_pops++;
                    if (s->sp >= (uint16_t)(g_vec28_sp_entry + 2)) {
                        g_vec28_tracing = false;
                    }
                }
            s->xpc = nx & 3;
            s->pc = ra;
            return 0;
        }
        /* IDLE 1/2/3: 0xF4E1, 0xF5E1, 0xF6E1, 0xF7E1 (mask 0xFCFF) */
        if ((op & 0xFCFF) == 0xF4E1) {
            if (s->pc >= 0x8000 && s->pc < 0x8020) {
                return consumed + s->lk_used;
            }
            s->idle = true;
            s->idle_vu = true;
            return 0;
        }
        /* F[4-7]xx generic accumulator family — promoted from F4 block to handle F5/F6/F7 variants. */
            /* F483/F583: SAT src (mask FEFF, 1 word) */
            if ((op & 0xFEFF) == 0xF483) {
                int src = (op >> 8) & 1;
                int64_t *acc = src ? &s->b : &s->a;
                int64_t val = sext40(*acc);
                uint16_t ovbit = src ? ST0_OVB : ST0_OVA;
                if (val > 0x7FFFFFFFLL) { *acc = sext40(0x7FFFFFFFLL); s->st0 |= ovbit; }
                else if (val < -0x80000000LL) { *acc = sext40(-0x80000000LL); s->st0 |= ovbit; }
                else s->st0 &= ~ovbit;          /* SPRU172C 4-153: "Affects OVsrc" */
                return consumed + s->lk_used;
            }

            /* F484/F584: NEG src[,dst] (mask FCFF, 1 word) */
            if ((op & 0xFCFF) == 0xF484) {
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int64_t val = sext40(src ? s->b : s->a);
                c54x_neg_abs_ovf(s, dst, -val);   /* exact: 2^39 for 80 0000 0000h */
                return consumed + s->lk_used;
            }

            /* F485/F585: ABS src[,dst] (mask FCFF, 1 word) */
            if ((op & 0xFCFF) == 0xF485) {
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int64_t val = sext40(src ? s->b : s->a);
                if (val < 0) val = -val;
                c54x_neg_abs_ovf(s, dst, val);
                return consumed + s->lk_used;
            }

            /* F48C/F58C: MPYA dst (mask FEFF, 1 word). */
            if ((op & 0xFEFF) == 0xF48C) {
                int dst = (op >> 8) & 1;
                int64_t prod = (int64_t)(int16_t)s->t * (int64_t)(int16_t)((s->a >> 16) & 0xFFFF);
                if (s->st1 & ST1_FRCT) prod <<= 1;
                if (dst) s->b = sext40(prod); else s->a = sext40(prod);
                return consumed + s->lk_used;
            }

            /* F48D/F58D: SQUR A,dst (mask FEFF, 1 word) */
            if ((op & 0xFEFF) == 0xF48D) {
                int dst = (op >> 8) & 1;
                int16_t ah = (int16_t)((s->a >> 16) & 0xFFFF);
                int64_t prod = (int64_t)ah * (int64_t)ah;
                if (s->st1 & ST1_FRCT) prod <<= 1;
                if (dst) s->b = sext40(prod); else s->a = sext40(prod);
                return consumed + s->lk_used;
            }

            /* F48E/F58E: EXP src (mask FEFF, 1 word) Count leading sign bits of accumulator, store
             * in T */
            if ((op & 0xFEFF) == 0xF48E) {
                int src = (op >> 8) & 1;
                int64_t val = sext40(src ? s->b : s->a);
                int exp = 0;
                if (val == 0) { exp = 0; }              /* SPRU172C 4-58: src = 0 -> T = 0 */
                else if (val == -1) { exp = 31; }
                else {
                    uint64_t uv = (val < 0) ? ~val : val;
                    uv &= 0xFFFFFFFFFFULL;
                    /* Count leading zeros from bit 38 down */
                    for (int i = 38; i >= 0; i--) {
                        if (uv & (1ULL << i)) break;
                        exp++;
                    }
                    exp -= 8; /* EXP = leading sign bits - 8 */
                }
                s->t = (uint16_t)(int16_t)exp;
                return consumed + s->lk_used;
            }

            /* F486/F586: MAX src (mask FEFF, 1 word) — keep max of A,B. */
            if ((op & 0xFEFF) == 0xF486) {
                int64_t sa = sext40(s->a), sb = sext40(s->b);
                int a_is_max = (sa > sb);
                int64_t mx = a_is_max ? sa : sb;
                if ((op >> 8) & 1) s->b = sext40(mx); else s->a = sext40(mx);
                if (a_is_max) s->st0 &= ~ST0_C; else s->st0 |= ST0_C;
                return consumed + s->lk_used;
            }

            /* F487/F587: MIN src (mask FEFF, 1 word) — keep min of A,B. */
            if ((op & 0xFEFF) == 0xF487) {
                int64_t sa = sext40(s->a), sb = sext40(s->b);
                int a_is_min = (sa < sb);
                int64_t mn = a_is_min ? sa : sb;
                if ((op >> 8) & 1) s->b = sext40(mn); else s->a = sext40(mn);
                if (a_is_min) s->st0 &= ~ST0_C; else s->st0 |= ST0_C;
                return consumed + s->lk_used;
            }

            /* F492/F592: ROLTC src (rotate left through TC, mask FEFF, 1 word). */
            if ((op & 0xFEFF) == 0xF492) {
                /* SPRU172C 4-149: 32-bit rotate. */
                int src = (op >> 8) & 1;
                int64_t *acc = src ? &s->b : &s->a;
                int64_t v = *acc & 0xFFFFFFFFLL;
                int new_tc = (int)((v >> 31) & 1);          /* bit 31 -> C */
                int old_tc = (s->st0 & ST0_TC) ? 1 : 0;
                *acc = (int64_t)(((uint32_t)v << 1) | (uint32_t)old_tc);
                if (new_tc) s->st0 |= ST0_C; else s->st0 &= ~ST0_C;
                return consumed + s->lk_used;
            }

            /* F49E/F59E: SUBC src (mask FEFF, 1 word) — conditional subtract for division */
            if ((op & 0xFEFF) == 0xF49E) {
                int src = (op >> 8) & 1;
                int64_t *acc = src ? &s->b : &s->a;
                int64_t val = sext40(*acc);
                if (val >= 0) { *acc = sext40((val << 1) + 1); }
                else { *acc = sext40(val << 1); }
                return consumed + s->lk_used;
            }

            if ((op & 0xFCFF) == 0xF48F) {
                int src, dst;
                c54x_f4_srcdst(op, &src, &dst);
                int64_t val = sext40(src ? s->b : s->a);
                int bit39 = (val >> 39) & 1;
                int bit38 = (val >> 38) & 1;
                {
                    /* SPRU172C 4-122: the shift is T(5-0), a 6-bit two's complement count
                     * (-16..31). */
                    int t = s->t & 0x3F;
                    if (t & 0x20) t -= 64;
                    if (t >= 0) val = sext40(val << t);
                    else        val = sext40(val >> (-t));   /* arithmetic shift (SXM) */
                    if (dst) s->b = val; else s->a = val;
                    /* Do NOT write T: SPRU172C has NORM read T, never set it. */
                }
                norm_tc(s, bit39, bit38);
                return consumed + s->lk_used;
            }

            /* F490/F590: ROR src (mask FEFF, 1 word) */
            if ((op & 0xFEFF) == 0xF490) {
                /* SPRU172C 4-150: 32-bit rotate. */
                int src = (op >> 8) & 1;
                int64_t *acc = src ? &s->b : &s->a;
                uint32_t v = (uint32_t)(*acc & 0xFFFFFFFFULL);
                uint32_t c = c54x_carry_in(s);
                uint32_t lsb = v & 1;
                *acc = (int64_t)((v >> 1) | (c << 31));
                if (lsb) s->st0 |= ST0_C; else s->st0 &= ~ST0_C;
                return consumed + s->lk_used;
            }

            /* F491/F591: ROL src (mask FEFF, 1 word) */
            if ((op & 0xFEFF) == 0xF491) {
                /* SPRU172C 4-148: 32-bit rotate. */
                int src = (op >> 8) & 1;
                int64_t *acc = src ? &s->b : &s->a;
                uint32_t v = (uint32_t)(*acc & 0xFFFFFFFFULL);
                uint32_t c = c54x_carry_in(s);
                uint32_t msb = (v >> 31) & 1;
                *acc = (int64_t)((v << 1) | c);
                if (msb) s->st0 |= ST0_C; else s->st0 &= ~ST0_C;
                return consumed + s->lk_used;
            }

            /* F488-F48B (mask FCFF, 1 word): MACA T,src[,dst] / MACAR / MASA T / MASAR. */
            if ((op & 0xFCFC) == 0xF488) {
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int64_t ahi  = (int64_t)(int16_t)((s->a >> 16) & 0xFFFF);
                int64_t prod = (int64_t)(int16_t)s->t * ahi;
                if (s->st1 & ST1_FRCT) prod <<= 1;
                int64_t base = sext40(src ? s->b : s->a);
                int64_t r = (op & 2) ? base - prod : base + prod;   /* F48A/B subtract */
                if (op & 1) r = (r + 0x8000) & ~(int64_t)0xFFFF;    /* F489/B round */
                if (dst) s->b = sext40(r); else s->a = sext40(r);
                return consumed + s->lk_used;
            }

            /* F493/F593: CMPL src (complement, mask FCFF, 1 word). */
            if ((op & 0xFCFF) == 0xF493) {
                /* src = bit 9, dst = bit 8 (c54x_f4_srcdst, binutils SRC/DST), as for NEG/ABS/RND:
                 * `CMPL A, B` (F593) complemented B into B. */
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int64_t v = sext40(~(src ? s->b : s->a) & 0xFFFFFFFFFFULL);
                if (dst) s->b = v; else s->a = v;
                return consumed + s->lk_used;
            }

            /* F49F/F59F: RND src (round, mask FCFF, 1 word). */
            if ((op & 0xFCFF) == 0xF49F) {
                /* src/dst bits as for NEG/ABS (c54x_f4_srcdst): `RND A, B` (F59F) rounded B into B. */
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int64_t v = sext40((src ? s->b : s->a) + 0x8000);
                if (dst) s->b = v; else s->a = v;
                return consumed + s->lk_used;
            }

            /* F480/F580: ADD src,ASM,dst (mask FCFF, 1 word) */
            if ((op & 0xFCFF) == 0xF480) {
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int64_t sv = sext40(src ? s->b : s->a);
                /* ADD src,ASM,dst: dst = dst + (src << ASM) (SPRU172C). */
                { int sh = asm_shift(s); if (sh >= 0) sv <<= sh; else sv >>= -sh; sv = sext40(sv); }
                if (dst) s->b = sext40(s->b + sv); else s->a = sext40(s->a + sv);
                return consumed + s->lk_used;
            }

            /* F481/F581: SUB src,ASM,dst (mask FCFF, 1 word) */
            if ((op & 0xFCFF) == 0xF481) {
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int64_t sv = sext40(src ? s->b : s->a);
                /* SUB src,ASM,dst: dst = dst - (src << ASM) (SPRU172C). */
                { int sh = asm_shift(s); if (sh >= 0) sv <<= sh; else sv >>= -sh; sv = sext40(sv); }
                if (dst) s->b = sext40(s->b - sv); else s->a = sext40(s->a - sv);
                return consumed + s->lk_used;
            }

            /* F482/F582: LD src,ASM,dst (mask FCFF, 1 word). */
            if ((op & 0xFCFF) == 0xF482) {
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int64_t sv = sext40(src ? s->b : s->a);
                { int sh = asm_shift(s); if (sh >= 0) sv <<= sh; else sv >>= -sh; }
                if (dst) s->b = sext40(sv); else s->a = sext40(sv);
                return consumed + s->lk_used;
            }

            if ((op & 0xFCF8) == 0xF4A8) {
                {
                    unsigned cc = (op >> 8) & 3, arx = op & 7;
                    uint16_t x = s->ar[arx], r = s->ar[0];
                    bool tc = cc == 0 ? (x == r) : cc == 1 ? (x < r) : cc == 2 ? (x > r) : (x != r);
                    if (tc) s->st0 |= ST0_TC; else s->st0 &= ~ST0_TC;
                    return consumed + s->lk_used;
                }
            }

            /* F4xx accumulator shift/load (1-word, mask FCE0): F400: ADD src,shift,dst F420: SUB
             * F440: LD F460: SFTA */
            if ((op & 0xFCE0) == 0xF400) {
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int shift = op & 0x1F; if (shift > 15) shift -= 32;
                int64_t sv = sext40(src ? s->b : s->a);
                if (shift >= 0) sv <<= shift; else sv >>= (-shift);
                int64_t dv = sext40(dst ? s->b : s->a);
                c54x_carry_add40(s, dv, sv);
                if (dst) s->b = sext40(dv + sv); else s->a = sext40(dv + sv);
                return consumed + s->lk_used;
            }

            if ((op & 0xFCE0) == 0xF420) {
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int shift = op & 0x1F; if (shift > 15) shift -= 32;
                int64_t sv = sext40(src ? s->b : s->a);
                if (shift >= 0) sv <<= shift; else sv >>= (-shift);
                int64_t dv = sext40(dst ? s->b : s->a);
                c54x_carry_sub40(s, dv, sv);
                if (dst) s->b = sext40(dv - sv); else s->a = sext40(dv - sv);
                return consumed + s->lk_used;
            }

            if ((op & 0xFCE0) == 0xF440) {
                int src, dst; c54x_f4_srcdst(op, &src, &dst);
                int shift = op & 0x1F; if (shift > 15) shift -= 32;
                int64_t sv = sext40(src ? s->b : s->a);
                if (shift >= 0) sv <<= shift; else sv >>= (-shift);
                if (dst) s->b = sext40(sv); else s->a = sext40(sv);
                return consumed + s->lk_used;
            }

            if ((op & 0xFCE0) == 0xF460) {
                c54x_sfta_exec(s, op);
                return consumed + s->lk_used;
            }

            if ((op & 0xFFF8) == 0xF4A0) {
                s->st0 = (s->st0 & ~ST0_ARP_MASK) | ((op & 7) << ST0_ARP_SHIFT);
                return consumed + s->lk_used;
            }

        /* F494/F594: SFTC src (mask FEFF, 1 word). */
        if ((op & 0xFEFF) == 0xF494) {
            int src = (op >> 8) & 1;
            int64_t *acc = src ? &s->b : &s->a;
            int64_t val = sext40(*acc);
            if (val != 0) {
                int b31 = (val >> 31) & 1;
                int b30 = (val >> 30) & 1;
                if (b31 == b30) *acc = sext40(val << 1);
            }
            return consumed + s->lk_used;
        }

        if (hi8 == 0xF4) {
            /* F4xx: unconditional branch/call and special instructions. */

            /* NOP — F495 per SPRU172C p.4-121 */
            if (op == 0xF495) {
                return 1; /* 1-word NOP */
            }
            /* TRAP K — F4C0-F4DF per SPRU172C p.4-195: SP-1, PC+1 → TOS, vector(IPTR*128 + K*4) →
             * PC */
            if ((op & 0xFFE0) == 0xF4C0) {
                int k = op & 0x1F;
                s->sp--;
                data_write(s, s->sp, (uint16_t)(s->pc + 1));
                uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
                s->pc = (iptr * 0x80) + k * 4;
                return 0;
            }

            /* F4xx arithmetic instructions (1-word, per tic54x-opc.c). */
            {
                /* F483/F583: SAT src (mask FEFF, 1 word) */
                if ((op & 0xFEFF) == 0xF483) {
                    int src = (op >> 8) & 1;
                    int64_t *acc = src ? &s->b : &s->a;
                    int64_t val = sext40(*acc);
                    if (val > 0x7FFFFFFFLL) *acc = sext40(0x7FFFFFFFLL);
                    else if (val < -0x80000000LL) *acc = sext40(-0x80000000LL);
                    return consumed + s->lk_used;
                }
                /* F484/F584: NEG src[,dst] (mask FCFF, 1 word) */
                if ((op & 0xFCFF) == 0xF484) {
                    int src, dst; c54x_f4_srcdst(op, &src, &dst);
                    int64_t val = sext40(src ? s->b : s->a);
                    if (dst) s->b = sext40(-val); else s->a = sext40(-val);
                    return consumed + s->lk_used;
                }
                /* F485/F585: ABS src[,dst] (mask FCFF, 1 word) */
                if ((op & 0xFCFF) == 0xF485) {
                    int src, dst; c54x_f4_srcdst(op, &src, &dst);
                    int64_t val = sext40(src ? s->b : s->a);
                    if (val < 0) val = -val;
                    if (dst) s->b = sext40(val); else s->a = sext40(val);
                    return consumed + s->lk_used;
                }
                /* F48C/F58C: MPYA dst (mask FEFF, 1 word) Multiply T * A(high), accumulate into dst */
                if ((op & 0xFEFF) == 0xF48C) {
                    int dst = (op >> 8) & 1;
                    int64_t prod = (int64_t)(int16_t)s->t * (int64_t)(int16_t)((s->a >> 16) & 0xFFFF);
                    if (s->st1 & ST1_FRCT) prod <<= 1;
                    if (dst) s->b = sext40(s->b + prod); else s->a = sext40(s->a + prod);
                    return consumed + s->lk_used;
                }
                /* F48D/F58D: SQUR A,dst (mask FEFF, 1 word) */
                if ((op & 0xFEFF) == 0xF48D) {
                    int dst = (op >> 8) & 1;
                    int16_t ah = (int16_t)((s->a >> 16) & 0xFFFF);
                    int64_t prod = (int64_t)ah * (int64_t)ah;
                    if (s->st1 & ST1_FRCT) prod <<= 1;
                    if (dst) s->b = sext40(prod); else s->a = sext40(prod);
                    return consumed + s->lk_used;
                }
                /* F48E/F58E: EXP src (mask FEFF, 1 word) Count leading sign bits of accumulator,
                 * store in T */
                if ((op & 0xFEFF) == 0xF48E) {
                    int src = (op >> 8) & 1;
                    int64_t val = sext40(src ? s->b : s->a);
                    int exp = 0;
                    if (val == 0 || val == -1) { exp = 31; }
                    else {
                        uint64_t uv = (val < 0) ? ~val : val;
                        uv &= 0xFFFFFFFFFFULL;
                        /* Count leading zeros from bit 38 down */
                        for (int i = 38; i >= 0; i--) {
                            if (uv & (1ULL << i)) break;
                            exp++;
                        }
                        exp -= 8; /* EXP = leading sign bits - 8 */
                    }
                    s->t = (uint16_t)(int16_t)exp;
                    return consumed + s->lk_used;
                }
                /* F48F/F58F: NORM — handled below (real implementation, not NOP) */
                /* F492/F592: MAX src (mask FEFF, 1 word) — keep max of A,B */
                if ((op & 0xFEFF) == 0xF492) {
                    int64_t sa = sext40(s->a), sb = sext40(s->b);
                    if (sa < sb) { s->a = s->b; s->st0 |= ST0_C; }
                    else { s->st0 &= ~ST0_C; }
                    return consumed + s->lk_used;
                }
                /* F493/F593: MIN src (mask FEFF, 1 word) — keep min of A,B */
                if ((op & 0xFEFF) == 0xF493) {
                    int64_t sa = sext40(s->a), sb = sext40(s->b);
                    if (sa > sb) { s->a = s->b; s->st0 |= ST0_C; }
                    else { s->st0 &= ~ST0_C; }
                    return consumed + s->lk_used;
                }
                /* F49E/F59E: SUBC src (mask FEFF, 1 word) — conditional subtract for division */
                if ((op & 0xFEFF) == 0xF49E) {
                    int src = (op >> 8) & 1;
                    int64_t *acc = src ? &s->b : &s->a;
                    int64_t val = sext40(*acc);
                    if (val >= 0) { *acc = sext40((val << 1) + 1); }
                    else { *acc = sext40(val << 1); }
                    return consumed + s->lk_used;
                }
              if ((op & 0xFCFF) == 0xF48F && (op & 0xFEFF) != 0xF48F) {
                  int nsrc = (op >> 9) & 1, ndst = (op >> 8) & 1;
                  int64_t nv = sext40(nsrc ? s->b : s->a);
                  int b39 = (nv >> 39) & 1, b38 = (nv >> 38) & 1;
                  int16_t t = (int16_t)s->t;
                  nv = (t >= 0) ? sext40(nv << t) : sext40(nv >> (-t));
                  if (ndst) s->b = nv; else s->a = nv;
                  norm_tc(s, b39, b38);
                  return consumed + s->lk_used;
              }
              if ((op & 0xFEFF) == 0xF48F) {
                  int src = (op >> 8) & 1;
                  int64_t val = sext40(src ? s->b : s->a);
                    int bit39 = (val >> 39) & 1;
                    int bit38 = (val >> 38) & 1;
                    {
                        int16_t t = (int16_t)s->t;
                        if (t >= 0) val = sext40(val << t);
                        else        val = sext40(val >> (-t));
                        if (src) s->b = val; else s->a = val;
                    }
                    norm_tc(s, bit39, bit38);
                    return consumed + s->lk_used;
                }
                /* F49F: DELAY (pipeline flush, NOP) */
                if (op == 0xF49F) { return consumed + s->lk_used; }
                /* F490/F590: ROR src (mask FEFF, 1 word) */
                if ((op & 0xFEFF) == 0xF490) {
                    int src = (op >> 8) & 1;
                    int64_t *acc = src ? &s->b : &s->a;
                    uint16_t c = c54x_carry_in(s); /* carry */
                    uint16_t lsb = *acc & 1;
                    *acc = sext40(((uint64_t)(*acc & 0xFFFFFFFFFFULL) >> 1) | ((uint64_t)c << 39));
                    if (lsb) s->st0 |= ST0_C; else s->st0 &= ~ST0_C;
                    return consumed + s->lk_used;
                }
                /* F491/F591: ROL src (mask FEFF, 1 word) */
                if ((op & 0xFEFF) == 0xF491) {
                    int src = (op >> 8) & 1;
                    int64_t *acc = src ? &s->b : &s->a;
                    uint16_t c = c54x_carry_in(s);
                    uint16_t msb = (*acc >> 39) & 1;
                    *acc = sext40(((*acc << 1) & 0xFFFFFFFFFFULL) | c);
                    if (msb) s->st0 |= ST0_C; else s->st0 &= ~ST0_C;
                    return consumed + s->lk_used;
                }
                /* F488/F588: MACA T,src[,dst] (mask FCFF, 1 word) */
                if ((op & 0xFCFF) == 0xF488) {
                    int src, dst; c54x_f4_srcdst(op, &src, &dst);
                    int64_t prod = (int64_t)(int16_t)s->t * (int64_t)(int16_t)((src ? s->b : s->a) >> 16);
                    if (s->st1 & ST1_FRCT) prod <<= 1;
                    if (dst) s->b = sext40(s->b + prod); else s->a = sext40(s->a + prod);
                    return consumed + s->lk_used;
                }
                /* F486/F586: CMPL src (complement, mask FEFF, 1 word) */
                if ((op & 0xFEFF) == 0xF486) {
                    int src = (op >> 8) & 1;
                    int64_t *acc = src ? &s->b : &s->a;
                    *acc = sext40(~(*acc) & 0xFFFFFFFFFFULL);
                    return consumed + s->lk_used;
                }
                /* F487/F587: RND src (round, mask FEFF, 1 word) */
                if ((op & 0xFEFF) == 0xF487) {
                    int src = (op >> 8) & 1;
                    int64_t *acc = src ? &s->b : &s->a;
                    *acc = sext40(*acc + 0x8000);
                    return consumed + s->lk_used;
                }
                /* F480/F580: ADD src,ASM,dst (mask FCFF, 1 word) */
                if ((op & 0xFCFF) == 0xF480) {
                    int src, dst; c54x_f4_srcdst(op, &src, &dst);
                    int64_t sv = sext40(src ? s->b : s->a);
                    { int sh = asm_shift(s); if (sh >= 0) sv <<= sh; else sv >>= -sh; sv = sext40(sv); }
                    if (dst) s->b = sext40(s->b + sv); else s->a = sext40(s->a + sv);
                    return consumed + s->lk_used;
                }
                /* F481/F581: SUB src,ASM,dst (mask FCFF, 1 word) */
                if ((op & 0xFCFF) == 0xF481) {
                    int src, dst; c54x_f4_srcdst(op, &src, &dst);
                    int64_t sv = sext40(src ? s->b : s->a);
                    { int sh = asm_shift(s); if (sh >= 0) sv <<= sh; else sv >>= -sh; sv = sext40(sv); }
                    if (dst) s->b = sext40(s->b - sv); else s->a = sext40(s->a - sv);
                    return consumed + s->lk_used;
                }
                if ((op & 0xFCFF) == 0xF482) {
                    int src, dst; c54x_f4_srcdst(op, &src, &dst);
                    int64_t sv = sext40(src ? s->b : s->a);
                    { int sh = asm_shift(s); if (sh >= 0) sv <<= sh; else sv >>= -sh; }
                    if (dst) s->b = sext40(sv); else s->a = sext40(sv);
                    return consumed + s->lk_used;
                }
                /* F4xx accumulator shift/load (1-word, mask FCE0): F400: ADD src,shift,dst F420:
                 * SUB F440: LD F460: SFTA */
                if ((op & 0xFCE0) == 0xF400) {
                    int src, dst; c54x_f4_srcdst(op, &src, &dst);
                    int shift = op & 0x1F; if (shift > 15) shift -= 32;
                    int64_t sv = sext40(src ? s->b : s->a);
                    if (shift >= 0) sv <<= shift; else sv >>= (-shift);
                    if (dst) s->b = sext40(s->b + sv); else s->a = sext40(s->a + sv);
                    return consumed + s->lk_used;
                }
                if ((op & 0xFCE0) == 0xF420) {
                    int src, dst; c54x_f4_srcdst(op, &src, &dst);
                    int shift = op & 0x1F; if (shift > 15) shift -= 32;
                    int64_t sv = sext40(src ? s->b : s->a);
                    if (shift >= 0) sv <<= shift; else sv >>= (-shift);
                    if (dst) s->b = sext40(s->b - sv); else s->a = sext40(s->a - sv);
                    return consumed + s->lk_used;
                }
                if ((op & 0xFCE0) == 0xF440) {
                    int src, dst; c54x_f4_srcdst(op, &src, &dst);
                    int shift = op & 0x1F; if (shift > 15) shift -= 32;
                    int64_t sv = sext40(src ? s->b : s->a);
                    if (shift >= 0) sv <<= shift; else sv >>= (-shift);
                    if (dst) s->b = sext40(sv); else s->a = sext40(sv);
                    return consumed + s->lk_used;
                }
                if ((op & 0xFCE0) == 0xF460) {
                    c54x_sfta_exec(s, op);
                    return consumed + s->lk_used;
                }
                if ((op & 0xFFF8) == 0xF4A0) {
                    s->st0 = (s->st0 & ~ST0_ARP_MASK) | ((op & 7) << ST0_ARP_SHIFT);
                    return consumed + s->lk_used;
                }
            }
                        /* F4Bx: RSBX -- reset bit in ST0 (bit 9=0, bit 8=0). */
            if ((op & 0xFFF0) == 0xF4B0) {
                int bit = op & 0x0F;
                s->st0 &= ~(1 << bit);
                return consumed + s->lk_used;
            }
            /* F494/F594: SFTC src (mask FEFF, 1 word). */
            if ((op & 0xFEFF) == 0xF494) {
                int src = (op >> 8) & 1;
                int64_t *acc = src ? &s->b : &s->a;
                int64_t val = sext40(*acc);
                if (val != 0) {
                    int b31 = (val >> 31) & 1;
                    int b30 = (val >> 30) & 1;
                    if (b31 == b30) *acc = sext40(val << 1);
                }
                return consumed + s->lk_used;
            }
            /* Remaining F4xx: unhandled — treat as 1-word NOP */
            return consumed + s->lk_used;
        }
        if (hi8 == 0xF0 || hi8 == 0xF1) {
            if ((op & 0xFCF0) == 0xF000 ||  /* ADD #lk, SHIFT, src, [dst] */
                (op & 0xFCF0) == 0xF010 ||  /* SUB */
                (op & 0xFCF0) == 0xF020 ||
                (op & 0xFCF0) == 0xF030 ||  /* AND */
                (op & 0xFCF0) == 0xF040 ||
                (op & 0xFCF0) == 0xF050) {  /* XOR */
                op2 = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
                consumed = 2;
                int subop     = (op >> 4) & 0xF;
                int shift_raw = op & 0xF;
                int shift     = shift_raw;
                if (subop >= 1 && subop <= 5 && (shift_raw & 0x8)) {
                    shift = shift_raw;          /* OP_SHFT: unsigned, 0..15 */
                }
                int src_b     = (op >> 9) & 1;
                int dst_b     = (op >> 8) & 1;
                int64_t src   = src_b ? s->b : s->a;
                /* ADD/SUB/LD take a signed lk; AND/OR/XOR an unsigned one. */
                int64_t lk_base = (subop <= 2) ? (int64_t)(int16_t)op2
                                               : (int64_t)(uint16_t)op2;
                int64_t lk_val  = (shift >= 0) ? (lk_base << shift)
                                               : (lk_base >> (-shift));
                int64_t result = src;
                switch (subop) {
                case 0x0: c54x_carry_add40(s, src, lk_val); result = src + lk_val; break;  /* [retenue] C */   /* ADD */
                case 0x1: c54x_carry_sub40(s, src, lk_val); result = src - lk_val; break;  /* [retenue] C */   /* SUB */
                case 0x2: result = lk_val;       break;   /* LD (src ignored) */
                case 0x3: result = src & lk_val; break;   /* AND */
                case 0x4: result = src | lk_val; break;
                case 0x5: result = src ^ lk_val; break;   /* XOR */
                }
                if (dst_b) s->b = sext40(result); else s->a = sext40(result);
                return consumed + s->lk_used;
            }
            /* F073: B pmad — unconditional branch (2-word). */
            if (op == 0xF073) {
                op2 = prog_fetch(s, s->pc + 1);
                s->pc = op2;
                return 0;
            }
            /* F074: CALL pmad — unconditional call (2-word). */
            if (op == 0xF074) {
                op2 = prog_fetch(s, s->pc + 1);
                s->sp--;
                data_write(s, s->sp, (uint16_t)(s->pc + 2));
                s->pc = op2;
                return 0;
            }

            /* F072: RPTB pmad — block repeat (2-word, non-delayed). */
            if (op == 0xF072) {
                op2 = prog_fetch(s, s->pc + 1);
                consumed = 2;
                s->rea = op2;
                s->rsa = (uint16_t)(s->pc + 2);
                s->rptb_active = true;
                s->st1 |= ST1_BRAF;
                return consumed + s->lk_used;
            }
            /* F07x: RPT/RPTZ/misc (F072-F074 handled above) */
            if (op == 0xF070) {
                /* F070: RPT #lku — repeat next instruction lku+1 times (2-word) */
                op2 = prog_fetch(s, s->pc + 1);
                consumed = 2;
                s->rpt_count = op2;
                s->rpt_active = true; s->rpt_fresh = true;
                s->pc += 2;
                return 0;
            }
            if ((op & 0xFEFF) == 0xF071 && op != 0xF071) {
                op2 = prog_fetch(s, s->pc + 1);
                consumed = 2;
                if ((op >> 8) & 1) s->b = 0; else s->a = 0;
                s->rpt_count = op2;
                s->rpt_active = true; s->rpt_fresh = true;
                s->pc += 2;
                return 0;
            }
            if (op == 0xF071) {
                /* F071: RPTZ dst, #lku — zero accumulator and repeat (2-word) */
                op2 = prog_fetch(s, s->pc + 1);
                consumed = 2;
                int dst = (op >> 8) & 1; /* bit 8 via FEFF mask */
                if (dst) s->b = 0; else s->a = 0;
                s->rpt_count = op2;
                s->rpt_active = true; s->rpt_fresh = true;
                s->pc += 2;
                return 0;
            }
            if ((op & 0xFFF0) == 0xF070) {
                /* F075-F07F: undefined, treat as 1-word NOP */
                return consumed + s->lk_used;
            }
            /* F0Bx/F1Bx are NOT RSBX/SSBX: per binutils tic54x-opc.c those are 0xF4B0/0xF5B0 mask
             * 0xFDF0. */
            /* F0xx/F1xx ALU with #lk immediate (2-word). */
            {
                uint8_t alu_op = (op >> 4) & 0xF;
                if (alu_op <= 5) {
                    op2 = prog_fetch(s, s->pc + 1);
                    consumed = 2;
                    int shift = op & 0xF;
                    int src_sel = (op >> 8) & 1;
                    int dst_sel = (op >> 9) & 1;
                    int64_t src_val = src_sel ? s->b : s->a;
                    int64_t *dst = (alu_op == 2)
                        ? (src_sel ? &s->b : &s->a)
                        : (dst_sel ? &s->b : &s->a);
                    int64_t lk_val;
                    if (alu_op <= 2)
                        lk_val = (int64_t)(int16_t)op2 << shift;
                    else
                        lk_val = (int64_t)(uint16_t)op2 << shift;
                    switch (alu_op) {
                    case 0: *dst = sext40(src_val + lk_val); break; /* ADD */
                    case 1: *dst = sext40(src_val - lk_val); break; /* SUB */
                    case 2: *dst = sext40(lk_val); break;
                    case 3: *dst = src_val & lk_val; break;         /* AND */
                    case 4: *dst = src_val | lk_val; break;
                    case 5: *dst = src_val ^ lk_val; break;         /* XOR */
                    }
                    return consumed + s->lk_used;
                }
                if (alu_op == 6) {
                    /* F06x: ADD/SUB/LD/AND/OR/XOR #lk,16 + MPY/MAC #lk */
                    uint8_t sub6 = op & 0xF;
                    op2 = prog_fetch(s, s->pc + 1);
                    consumed = 2;
                    int src_sel =((op >> 9) & 1);
                    int dst_sel =((op >> 8) & 1);
                    int dst8    = (op >> 8) & 1;   /* LD #lk,16 / MPY #lk : DST = bit 8 */
                    int64_t src_val = src_sel ? s->b : s->a;
                    int64_t *dst = dst_sel ? &s->b : &s->a;
                    switch (sub6) {
                    case 0: c54x_carry_add40(s, src_val, (int64_t)(int16_t)op2 << 16);
                            *dst = sext40(src_val + ((int64_t)(int16_t)op2 << 16)); break;
                    case 1: c54x_carry_sub40(s, src_val, (int64_t)(int16_t)op2 << 16);
                            *dst = sext40(src_val - ((int64_t)(int16_t)op2 << 16)); break;
                    case 2: dst = dst8 ? &s->b : &s->a;
                            *dst = sext40((int64_t)(int16_t)op2 << 16); break;
                    case 3: *dst = src_val & ((int64_t)(uint16_t)op2 << 16); break;
                    case 4: *dst = src_val | ((int64_t)(uint16_t)op2 << 16); break;
                    case 5: *dst = src_val ^ ((int64_t)(uint16_t)op2 << 16); break;
                    case 6: /* MPY #lk, dst */
                            dst = dst8 ? &s->b : &s->a;
                            { int64_t p = (int64_t)(int16_t)s->t * (int64_t)(int16_t)op2;
                              if (s->st1 & ST1_FRCT) p <<= 1;
                              *dst = sext40(p); } break;
                    case 7: /* MAC #lk, src[,dst] */
                            { int64_t p = (int64_t)(int16_t)s->t * (int64_t)(int16_t)op2;
                              if (s->st1 & ST1_FRCT) p <<= 1;
                              *dst = sext40(src_val + p); } break;
                    default: break;
                    }
                    return consumed + s->lk_used;
                }
                if (alu_op >= 8) {
                    /* F08x-F0Fx: accumulator-to-accumulator ops (1-word). */
                    int src_sel = (op >> 9) & 1;   /* bit 9 = SRC */
                    int dst_sel = (op >> 8) & 1;   /* bit 8 = DST */
                    int64_t sv = src_sel ? s->b : s->a;
                    int64_t *dst = dst_sel ? &s->b : &s->a;
                    int shift = op & 0x1F;
                    if (shift > 15) shift -= 32;
                    uint8_t aop = (op >> 5) & 0x7;
                    int64_t shifted;
                    if (aop == 7) { if (shift >= 0) shifted = sv << shift; else shifted = sv >> (-shift); }
                    else          shifted = c54x_logic_shifted(sv, shift);
                    int64_t first = *dst;
                    switch (aop) {
                    case 4: *dst = c54x_logic_result(sext40(first) & sext40(shifted)); break;
                    case 5: *dst = c54x_logic_result(sext40(first) | sext40(shifted)); break;
                    case 6: *dst = c54x_logic_result(sext40(first) ^ sext40(shifted)); break;
                    case 7: c54x_sftl_exec(s, op); break;   /* SFTL: 32-bit, sets C */
                    default: break;
                    }
                    return consumed + s->lk_used;
                }
            }
            goto unimpl;
        }
        /* F272/F274/F273: RPTBD/CALLD/RETD — must check BEFORE LMS */
        if (op == 0xF272) {
            /* RPTBD pmad — delayed block repeat (2 words). */
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            s->rea = op2;
            s->rsa = (uint16_t)(s->pc + 4);
            s->rptb_active = true;
            s->st1 |= ST1_BRAF;
            return consumed + s->lk_used;
        }
        if (op == 0xF274) {
            /* CALLD pmad — delayed call (2 words, 2 delay slots). */
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            s->sp--;
            data_write(s, s->sp, (uint16_t)(s->pc + 4));
            s->delayed_pc  = op2;
            s->delay_slots = 2;
            return consumed + s->lk_used;
        }
        if (op == 0xF273) {
            /* BD pmad — delayed branch (2 words, 2 delay slots), NO stack access. */
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            s->delayed_pc  = op2;
            s->delay_slots = 2;
            return consumed + s->lk_used;
        }
        /* F2xx dispatch ===================================================== */
        if (hi8 == 0xF2) {
            /* F260-F267 : 2-word ALU #lk,16 + MAC #lk (mask FCFF) */
            if ((op & 0xFCFF) == 0xF060 ||  /* ADD */
                (op & 0xFCFF) == 0xF061 ||  /* SUB */
                (op & 0xFCFF) == 0xF062 ||
                (op & 0xFCFF) == 0xF063 ||  /* AND */
                (op & 0xFCFF) == 0xF064 ||
                (op & 0xFCFF) == 0xF065 ||  /* XOR */
                (op & 0xFCFF) == 0xF067) {  /* MAC */
                op2 = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
                consumed = 2;
                int sub = op & 0x7;
                int src_b = (op >> 9) & 1;
                int dst_b = (op >> 8) & 1;
                int64_t src = src_b ? s->b : s->a;
                int64_t result = src;
                switch (sub) {
                case 0x0: c54x_carry_add40(s, src, (int64_t)(int16_t)op2 << 16); result = src + ((int64_t)(int16_t)op2 << 16); break;  /* [retenue] C */
                case 0x1: c54x_carry_sub40(s, src, (int64_t)(int16_t)op2 << 16); result = src - ((int64_t)(int16_t)op2 << 16); break;  /* [retenue] C */
                case 0x2: result = ((int64_t)(int16_t)op2 << 16); break;
                case 0x3: result = src & (((int64_t)op2) << 16); break;
                case 0x4: result = src | (((int64_t)op2) << 16); break;
                case 0x5: result = src ^ (((int64_t)op2) << 16); break;
                case 0x7: {
                    int64_t prod = (int64_t)(int16_t)s->t * (int64_t)(int16_t)op2;
                    if (s->st1 & ST1_FRCT) prod <<= 1;
                    result = src + prod; break;
                }
                }
                if (dst_b) s->b = sext40(result); else s->a = sext40(result);
                return consumed + s->lk_used;
            }
            /* F200/F210/F220/F230/F240/F250 : 2-word ALU #lk,shift (mask FCF0) */
            if ((op & 0xFCF0) == 0xF000 ||  /* ADD */
                (op & 0xFCF0) == 0xF010 ||
                (op & 0xFCF0) == 0xF020 ||
                (op & 0xFCF0) == 0xF030 ||  /* AND */
                (op & 0xFCF0) == 0xF040 ||
                (op & 0xFCF0) == 0xF050) {  /* XOR */
                op2 = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
                consumed = 2;
                int subop = (op >> 4) & 0xF;
                int shift_raw = op & 0xF;
                int shift = shift_raw;
                int src_b = (op >> 9) & 1;
                int dst_b = (op >> 8) & 1;
                int64_t src = src_b ? s->b : s->a;
                int64_t lk_signed = (subop <= 2) ? (int64_t)(int16_t)op2
                                                 : (int64_t)(uint16_t)op2;
                int64_t lk_val = (shift >= 0) ? (lk_signed << shift)
                                              : (lk_signed >> (-shift));
                int64_t result = src;
                switch (subop) {
                case 0x0: c54x_carry_add40(s, src, lk_val); result = src + lk_val; break;  /* [retenue] C */
                case 0x1: c54x_carry_sub40(s, src, lk_val); result = src - lk_val; break;  /* [retenue] C */
                case 0x2: result = lk_val; break;
                case 0x3: result = src & lk_val; break;
                case 0x4: result = src | lk_val; break;
                case 0x5: result = src ^ lk_val; break;
                }
                if (dst_b) s->b = sext40(result); else s->a = sext40(result);
                return consumed + s->lk_used;
            }
            /* F280-F2FF : 1-word shift class (AND/OR/XOR/SFTL src,shift,dst) FCE0 */
            if ((op & 0xFCE0) == 0xF080 ||  /* AND */
                (op & 0xFCE0) == 0xF0A0 ||
                (op & 0xFCE0) == 0xF0C0 ||  /* XOR */
                (op & 0xFCE0) == 0xF0E0) {  /* SFTL */
                int sub = (op >> 5) & 0x7;
                int src_b = (op >> 9) & 1;
                int dst_b = (op >> 8) & 1;
                int shift_raw = op & 0x1F;
                int shift = (shift_raw & 0x10) ? (shift_raw - 32) : shift_raw;
                int64_t src = src_b ? s->b : s->a;
                int64_t result = src;
                switch (sub) {
                case 0x4: { int64_t dst_in = dst_b ? s->b : s->a;
                            int64_t sh = c54x_logic_shifted(src, shift);
                            result = c54x_logic_result(dst_in & sh);   /* dst = dst OP (src << SHIFT), SPRU172C */ break; }
                case 0x5: { int64_t dst_in = dst_b ? s->b : s->a;
                            int64_t sh = c54x_logic_shifted(src, shift);
                            result = c54x_logic_result(dst_in | sh);   /* dst = dst OP (src << SHIFT), SPRU172C */ break; }
                case 0x6: { int64_t dst_in = dst_b ? s->b : s->a;
                            int64_t sh = c54x_logic_shifted(src, shift);
                            result = c54x_logic_result(dst_in ^ sh);   /* dst = dst OP (src << SHIFT), SPRU172C */ break; }
                case 0x7:   /* SFTL src,SHIFT,DST: 32-bit logical shift, sets C */
                    c54x_sftl_exec(s, op);
                    return consumed + s->lk_used;
                }
                if (dst_b) s->b = sext40(result); else s->a = sext40(result);
                return consumed + s->lk_used;
            }
            /* F2xx unmapped: log once, then NOP. */
            return consumed + s->lk_used;
        }
        /* F8xx: branches, RPT, BANZ, CALL, RET variants */
        if (hi8 == 0xF8) {
            uint8_t sub = (op >> 4) & 0xF;
            /* F820 (624 sites) and F830 (543 sites) are BC pmad,cond per tic54x-opc.c (bc = 0xF800
             * mask 0xFF00). */
            if (sub == 0x2 || sub == 0x3) {
                op2 = prog_fetch(s, s->pc + 1);
                consumed = 2;
                int64_t acc_signed = (s->a & 0x8000000000LL)
                                     ? (s->a | ~0xFFFFFFFFFFLL) : s->a;
                bool take = false;
                /* Real TC semantics (SPRU172C: F820 = bc ntc, F830 = bc tc) are used ONLY when the
                 * previous instruction actually sets TC, i.e. */
                bool tc_strict =((g_prev_op & 0xFE00) == 0x6000) || (g_tc_fiable != 0) || ((g_prev_op & 0xFCFF) == 0xF48F) || (((g_prev_op & 0xFCF8) == 0xF4A8 || (g_prev_op & 0xFF00) == 0x9600 || (g_prev_op & 0xFF00) == 0x3400 || (((g_prev_op & 0xFE00) == 0x7600) && (g_prev2_op & 0xFE00) == 0x6000)) != 0);
                tc_strict = true;
                if ((op & 0x0F) != 0) {
                    bool tc = (s->st0 & ST0_TC) != 0;
                    bool c  = (s->st0 & ST0_C) != 0;
                    take = (sub == 0x2) ? !tc : tc;
                    if ((op & 0x0C) == 0x0C) take = take && c;
                    else if ((op & 0x0C) == 0x08) take = take && !c;
                    if (take) { s->pc = op2; return 0; }
                    return consumed + s->lk_used;
                }
                if (tc_strict) {
                    bool tc = (s->st0 & ST0_TC) != 0;
                    take = (sub == 0x2) ? !tc : tc;     /* 0x2=NTC, 0x3=TC */
                } else {
                    if (sub == 0x2)      take = (acc_signed != 0);
                    else /* sub==0x3 */  take = (acc_signed == 0);
                }
                if (take) { s->pc = op2; return 0; }
                return consumed + s->lk_used;
            }
            /* Per tic54x-opc.c: F880-F8FF mask FF80 = FB pmad (FAR branch unconditional) The low 7
             * bits of the opcode word encode the target XPC bits. */
            if ((op & 0xFF80) == 0xF880) {
                op2 = prog_fetch(s, s->pc + 1);
                consumed = 2;
                uint8_t new_xpc = (op & 0x7F) & 0x03;
                s->xpc = new_xpc;
                s->pc  = op2;
                return 0;
            }
            if (sub >= 0x8 && sub <= 0xB) {
                op2 = prog_fetch(s, s->pc + 1);
                s->pc = op2;
                return 0;
            }
            /* F86x/F87x: BC pmad, ANOV/AOV/BNOV/BOV (2 words; tic54x-opc.c bc = F800 mask FF00,
             * cond 60h/70h, +08h for B). */
            if (sub == 0x6 || sub == 0x7) {
                op2 = prog_fetch(s, s->pc + 1);
                if (c54x_cond_true(s, (uint8_t)(op & 0x7F))) { s->pc = op2; return 0; }
                return 2;
            }
            /* F84x/F85x: BC pmad with an ACC condition (2 words). */
            if (sub == 0x4 || sub == 0x5) {
                op2 = prog_fetch(s, s->pc + 1);
                consumed = 2;
                uint8_t cc = op & 0xFF;
                int64_t acc  = (cc & 0x08) ? s->b : s->a;
                int64_t accs = (acc & 0x8000000000LL) ? (acc | ~0xFFFFFFFFFFLL) : acc;
                bool take;
                switch (cc & 0x07) {
                case 0x2: take = (accs >= 0); break;   /* AGEQ */
                case 0x3: take = (accs <  0); break;   /* ALT */
                case 0x4: take = (accs != 0); break;   /* ANEQ */
                case 0x5: take = (accs == 0); break;   /* AEQ */
                case 0x6: take = (accs >  0); break;   /* AGT */
                case 0x7: take = (accs <= 0); break;   /* ALEQ */
                default:  take = false;       break;   /* 0/1 reserved */
                }
                if (take) { s->pc = op2; return 0; }
                return consumed + s->lk_used;
            }
            /* F8Cx-F8Fx: CALL/CALLD pmad (2 words) */
            if (sub >= 0xC) {
                op2 = prog_fetch(s, s->pc + 1);
                s->sp--;
                data_write(s, s->sp, (uint16_t)(s->pc + 2));
                s->pc = op2;
                return 0;
            }
            /* F80x-F81x: BC pmad, cond (2 words). */
            if (sub <= 0x1) {
                static int ancien = -1;
                if (ancien < 0) { const char *e = getenv("CALYPSO_BC_C_BANZ"); ancien = e && *e == '1'; }
                if (ancien) {
                    int nar = op & 0x07;
                    uint16_t old_ar = s->ar[nar];
                    addr = resolve_smem(s, op, &ind);
                    op2 = prog_fetch(s, s->pc + 1);
                    consumed = 2;
                    if (old_ar != 0) {
                        s->pc = op2;
                        return 0;
                    }
                    return consumed + s->lk_used;
                }
                op2 = prog_fetch(s, s->pc + 1);
                if (c54x_cond_true(s, (uint8_t)(op & 0x7F))) { s->pc = op2; return 0; }
                return 2;
            }
            /* Fallback: RPT Smem (F8xx sub not handled above) */
            addr = resolve_smem(s, op, &ind);
            s->rpt_count = data_read(s, addr);
            s->rpt_active = true; s->rpt_fresh = true;
            s->pc += consumed;
            return 0;
        }
        /* F3xx: dispatch per binutils tic54x-opc.c (verified against insn_template struct
         * include/opcode/tic54x.h:85-150). */
        if (hi8 == 0xF3) {

            /* F360-F367: 2-word with mask FCFF (#lk<<16 variants). */
            if ((op & 0xFCFF) == 0xF060 ||  /* ADD #lk<<16, src, [dst] */
                (op & 0xFCFF) == 0xF061 ||  /* SUB */
                (op & 0xFCFF) == 0xF063 ||  /* AND */
                (op & 0xFCFF) == 0xF064 ||
                (op & 0xFCFF) == 0xF065 ||  /* XOR */
                (op & 0xFCFF) == 0xF067) {  /* MAC #lk, src, [dst] */
                op2 = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
                consumed = 2;
                int sub = op & 0x7;
                int src_b = (op >> 9) & 1;
                int dst_b = (op >> 8) & 1;
                int64_t src = src_b ? s->b : s->a;
                int64_t result = src;
                switch (sub) {
                case 0x0: c54x_carry_add40(s, src, (int64_t)(int16_t)op2 << 16); result = src + ((int64_t)(int16_t)op2 << 16); break;  /* [retenue] C */
                case 0x1: c54x_carry_sub40(s, src, (int64_t)(int16_t)op2 << 16); result = src - ((int64_t)(int16_t)op2 << 16); break;  /* [retenue] C */
                case 0x3: result = src & (((int64_t)op2) << 16); break;
                case 0x4: result = src | (((int64_t)op2) << 16); break;
                case 0x5: result = src ^ (((int64_t)op2) << 16); break;
                case 0x7: { /* MAC: dst = src + T * lk */
                    int64_t prod = (int64_t)(int16_t)s->t * (int64_t)(int16_t)op2;
                    if (s->st1 & ST1_FRCT) prod <<= 1;
                    result = src + prod;
                    break;
                }
                }
                if (dst_b) s->b = sext40(result); else s->a = sext40(result);
                return consumed + s->lk_used;
            }

            /* F300-F35F: 2-word with mask FCF0 (ALU #lk + 4-bit shift). */
            if ((op & 0xFCF0) == 0xF000 ||  /* ADD #lk, SHIFT, src, [dst] */
                (op & 0xFCF0) == 0xF010 ||
                (op & 0xFCF0) == 0xF020 ||  /* LD (binutils mask FEF0, no src) */
                (op & 0xFCF0) == 0xF030 ||  /* AND */
                (op & 0xFCF0) == 0xF040 ||
                (op & 0xFCF0) == 0xF050) {  /* XOR */
                op2 = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
                consumed = 2;
                int subop = (op >> 4) & 0xF;
                int shift_raw = op & 0xF;
                int shift = shift_raw;
                int src_b = (op >> 9) & 1;
                int dst_b = (op >> 8) & 1;
                int64_t src = src_b ? s->b : s->a;
                /* ADD/SUB/LD : lk signed-extended ; AND/OR/XOR : lk unsigned. */
                int64_t lk_val;
                if (subop <= 2) {
                    int64_t lk_signed = (int64_t)(int16_t)op2;
                    lk_val = (shift >= 0) ? (lk_signed << shift)
                                          : (lk_signed >> (-shift));
                } else {
                    int64_t lk_unsigned = (int64_t)(uint16_t)op2;
                    lk_val = (shift >= 0) ? (lk_unsigned << shift)
                                          : (lk_unsigned >> (-shift));
                }
                int64_t result = src;
                switch (subop) {
                case 0x0: c54x_carry_add40(s, src, lk_val); result = src + lk_val; break;  /* [retenue] C */   /* ADD */
                case 0x1: c54x_carry_sub40(s, src, lk_val); result = src - lk_val; break;  /* [retenue] C */   /* SUB */
                case 0x2: result = lk_val; break;         /* LD (src ignored) */
                case 0x3: result = src & lk_val; break;   /* AND */
                case 0x4: result = src | lk_val; break;
                case 0x5: result = src ^ lk_val; break;   /* XOR */
                }
                if (dst_b) s->b = sext40(result); else s->a = sext40(result);
                return consumed + s->lk_used;
            }

            /* F380-F3FF: 1-word AND/OR/XOR/SFTL src,SHIFT,DST (mask FCE0). */
            if ((op & 0xFCE0) == 0xF080 ||  /* AND */
                (op & 0xFCE0) == 0xF0A0 ||
                (op & 0xFCE0) == 0xF0C0 ||  /* XOR */
                (op & 0xFCE0) == 0xF0E0) {  /* SFTL */
                int sub = (op >> 5) & 0x7;
                int src_b = (op >> 9) & 1;
                int dst_b = (op >> 8) & 1;
                int shift_raw = op & 0x1F;
                int shift = (shift_raw & 0x10) ? (shift_raw - 32) : shift_raw;
                int64_t src = src_b ? s->b : s->a;
                int64_t result = src;
                switch (sub) {
                case 0x4: { /* AND src,SHIFT,DST: DST = SRC & (DST_in << shift) */
                    int64_t dst_in = dst_b ? s->b : s->a;
                    int64_t sh = c54x_logic_shifted(src, shift);
                    result = c54x_logic_result(dst_in & sh);   /* dst = dst OP (src << SHIFT), SPRU172C */
                    break;
                }
                case 0x5: {
                    int64_t dst_in = dst_b ? s->b : s->a;
                    int64_t sh = c54x_logic_shifted(src, shift);
                    result = c54x_logic_result(dst_in | sh);   /* dst = dst OP (src << SHIFT), SPRU172C */
                    break;
                }
                case 0x6: { /* XOR */
                    int64_t dst_in = dst_b ? s->b : s->a;
                    int64_t sh = c54x_logic_shifted(src, shift);
                    result = c54x_logic_result(dst_in ^ sh);   /* dst = dst OP (src << SHIFT), SPRU172C */
                    break;
                }
                case 0x7:   /* SFTL src,SHIFT,DST: 32-bit logical shift, sets C */
                    c54x_sftl_exec(s, op);
                    return consumed + s->lk_used;
                }
                if (dst_b) s->b = sext40(result); else s->a = sext40(result);
                return consumed + s->lk_used;
            }

            /* F320-F32F + F368-F37F: unmapped per binutils. */
            return consumed + s->lk_used;
        }
        /* F6xx: various — LD/ST acc-acc, ABDST, SACCD, etc. */
        if (hi8 == 0xF6) {
            uint8_t sub = (op >> 4) & 0xF;
            if (sub == 0x2) {
                /* F62x: LD A, dst_shift, B or LD B, dst_shift, A */
                int dst = op & 1;
                if (dst) s->b = s->a; else s->a = s->b;
                return consumed + s->lk_used;
            }
            if (sub == 0x6) {
                /* F66x: LD A/B with shift to other acc */
                int dst = op & 1;
                if (dst) s->b = s->a; else s->a = s->b;
                return consumed + s->lk_used;
            }
            if (sub == 0xB) {
                /* F6Bx: RSBX -- reset bit in ST1 (bit 9=1, bit 8=0). */
                int bit = op & 0x0F;
                s->st1 &= ~(1 << bit);
                return consumed + s->lk_used;
            }
            /* Delayed branches/calls/returns from PROM (per tic54x-opc.c). */
            if (op == 0xF6EB) {
                /* RETED — return from interrupt, enable interrupts, delayed. */
                uint16_t ra = data_read(s, s->sp); s->sp++;
                s->st1 &= ~ST1_INTM;
                s->delayed_pc  = ra;
                s->delay_slots = 2;
                if (g_vec28_tracing) {
                    g_vec28_trace_pops++;
                    if (s->sp >= (uint16_t)(g_vec28_sp_entry + 2)) {
                        g_vec28_tracing = false;
                    }
                }
                return consumed + s->lk_used;
            }
            if (op == 0xF69B) {
                /* RETFD — fast return, delayed. */
                uint16_t ra = data_read(s, s->sp); s->sp++;
                s->st1 &= ~ST1_INTM;
                s->delayed_pc  = ra;
                s->delay_slots = 2;
                return consumed + s->lk_used;
            }
            if (op == 0xF6E2 || op == 0xF6E3) {
                /* BACCD A / CALAD A — delayed branch/call to acc(low). */
                uint16_t tgt = (uint16_t)(s->a & 0xFFFF);
                bool is_call = (op == 0xF6E3);
                /* Pre-load context: dump the 8 words preceding PC (in OVLY the executor reads from
                 * DARAM, mirror that). */
                int pre_ovly = (s->pmst & PMST_OVLY) && s->pc >= 0x80 && s->pc < 0x2800;
                uint16_t pre[8];
                for (int i = 0; i < 8; i++) {
                    uint16_t a = (uint16_t)(s->pc - 8 + i);
                    pre[i] = pre_ovly ? s->data[a] : s->prog[a];
                }
                if (is_call) {
                    uint16_t ret_pc = (uint16_t)(s->pc + 3);
                    s->sp = (s->sp - 1) & 0xFFFF;
                    data_write(s, s->sp, ret_pc);
                }
                s->delayed_pc  = tgt;
                s->delay_slots = 2;
                return consumed + s->lk_used;
            }
            if (op == 0xF6E4 || op == 0xF6E5) {
                /* FRETD / FRETED — far return, delayed. */
                s->xpc = data_read(s, s->sp); s->sp++;
                if (s->xpc > 3) s->xpc &= 3;
                uint16_t ra = data_read(s, s->sp); s->sp++;
                if (op == 0xF6E5) s->st1 &= ~ST1_INTM;
                if (g_vec28_tracing) {
                    g_vec28_trace_pops++;
                    if (s->sp >= (uint16_t)(g_vec28_sp_entry + 2)) {
                        g_vec28_tracing = false;
                    }
                }
                s->delayed_pc  = ra;
                s->delay_slots = 2;
                return consumed + s->lk_used;
            }
            if (op == 0xF6E6 || op == 0xF6E7) {
                /* FBACCD A / FCALAD A — far delayed branch/call to A. */
                uint16_t tgt = (uint16_t)(s->a & 0xFFFF);
                uint8_t  new_xpc = (uint8_t)((s->a >> 16) & 0xFF);
                if (new_xpc > 3) new_xpc &= 3;
                bool is_call = (op == 0xF6E7);
                if (is_call) {
                    /* FCALAD (F6E7): pushes XPC and the return PC unconditionally (FL_FAR). */
                    c54x_far_push(s, (uint16_t)(s->pc + 3));
                }
                s->xpc         = new_xpc;
                s->delayed_pc  = tgt;
                s->delay_slots = 2;
                return consumed + s->lk_used;
            }
            if (sub >= 0x8) {
                int xar = (op >> 4) & 0x07;
                int yar = op & 0x07;
                uint16_t val = data_read(s, s->ar[xar]);
                data_write(s, s->ar[yar], val);
                if ((op >> 7) & 1) s->ar[xar]--; else s->ar[xar]++;
                if ((op >> 3) & 1) s->ar[yar]--; else s->ar[yar]++;
                return consumed + s->lk_used;
            }
            return consumed + s->lk_used;
        }
        /* F5xx: SSBX or RPT #k */
        if (hi8 == 0xF5) {
            /* F5Bx: SSBX -- set bit in ST0 (bit 9=0, bit 8=1). */
            if ((op & 0xFFF0) == 0xF5B0) {
                int bit = op & 0x0F;
                s->st0 |= (1 << bit);
                return consumed + s->lk_used;
            }
            /* Note: 0xF5E2/F5E3 (BACC B / CALA B) are handled earlier alongside their F4
             * counterparts, so they never reach this F5xx block. */
            /* RPT #k (short immediate) — kept as fallback, must advance PC. */
            s->rpt_count = op & 0xFF;
            s->rpt_active = true; s->rpt_fresh = true;
            s->pc += 1;
            return 0;
        }
        /* DIAG: log F7xx executions before the (buggy) LD #k8 dispatch. */
        /* F7Bx: SSBX bit, ST1 (incl. */
        if ((op & 0xFFF0) == 0xF7B0) {
            int bit = op & 0x0F;
            s->st1 |= (1 << bit);
            return consumed + s->lk_used;
        }
        /* F7xx: LD/ST #k to various registers */
        if (hi8 == 0xF7) {
            uint8_t sub = (op >> 4) & 0xF;
            uint16_t k = op & 0xFF;
            if (op == 0xF7E2 || op == 0xF7E3) {
                uint16_t tgt = (uint16_t)(s->b & 0xFFFF);
                if (op == 0xF7E3) {
                    uint16_t ret_pc = (uint16_t)(s->pc + 3);
                    s->sp = (s->sp - 1) & 0xFFFF;
                    data_write(s, s->sp, ret_pc);
                }
                s->delayed_pc  = tgt;
                s->delay_slots = 2;
                return consumed + s->lk_used;
            }
            if (op == 0xF7E6 || op == 0xF7E7) {
                uint16_t tgt = (uint16_t)(s->b & 0xFFFF);
                uint8_t  new_xpc = (uint8_t)((s->b >> 16) & 0xFF);
                if (new_xpc > 3) new_xpc &= 3;
                if (op == 0xF7E7) {
                    c54x_far_push(s, (uint16_t)(s->pc + 3));
                }
                s->xpc         = new_xpc;
                s->delayed_pc  = tgt;
                s->delay_slots = 2;
                return consumed + s->lk_used;
            }
            if ((op & 0xFFE0) == 0xF7C0) {
                /* INTR K: SP-1 -> SP, PC+1 -> TOS, vector(IPTR*128 + K*4) -> PC, 1 -> INTM, IFR bit
                 * of a maskable vector (K >= 16) cleared. */
                int kv = op & 0x1F;
                uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
                s->sp = (s->sp - 1) & 0xFFFF;
                data_write(s, s->sp, (uint16_t)(s->pc + 1));
                s->st1 |= ST1_INTM;
                if (kv >= 16) s->ifr &= (uint16_t)~(1u << (kv - 16));
                s->pc = (uint16_t)(iptr * 0x80 + kv * 4);
                return 0;
            }
            if (op == 0xF7E0) {
                /* RESET (software): (IPTR)<<7 -> PC; OVA=OVB=0, C=TC=1, ARP=0, DP=0; SXM=XF=INTM=1,
                 * ASM=BRAF=HM=C16=FRCT=CMPT=CPL=OVM=0; IFR=0. */
                uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
                s->st0 = ST0_C | ST0_TC;
                s->st1 = ST1_INTM | ST1_SXM | ST1_XF;
                s->ifr = 0;
                s->rpt_active = false;
                s->delay_slots = 0;
                s->pc = (uint16_t)(iptr * 0x80);
                return 0;
            }
            if (sub == 0xE || sub == 0xF) {
                /* F7E0..F7FF : RESET (0xF7E0 exact) + reserved. */
                return consumed + s->lk_used;
            }
            switch (sub) {
            case 0x0: /* F70x: LD #k8, ASM */
                s->st1 = (s->st1 & ~ST1_ASM_MASK) | (k & ST1_ASM_MASK);
                break;
            case 0x1: /* F71x: LD #k8, AR0 */
                s->ar[0] = k; break;
            case 0x2: /* F72x: LD #k8, AR1 */
                s->ar[1] = k; break;
            case 0x3: s->ar[2] = k; break;
            case 0x4: s->ar[3] = k; break;
            case 0x5: s->ar[4] = k; break;
            case 0x6: s->ar[5] = k; break;
            case 0x7: s->ar[6] = k; break;
            case 0x8: /* F78x: LD #k8, T */
                s->t = (s->st1 & ST1_SXM) ? (uint16_t)(int8_t)k : k; break;
            case 0x9: /* F79x: LD #k8, DP */
                s->st0 = (s->st0 & ~ST0_DP_MASK) | (k & ST0_DP_MASK);
                break;
            case 0xA: /* F7Ax: LD #k8, ARP */
                s->st0 = (s->st0 & ~ST0_ARP_MASK) | ((k & 7) << ST0_ARP_SHIFT); break;
            case 0xB: s->ar[7] = k; break; /* F7Bx: LD #k8, AR7 */
            case 0xC: /* F7Cx: LD #k8u, BK */
                /* Second BK write site (LD #k8,BK): names the writer and the value. */
                {
                }
                s->bk = k; break;
            case 0xD: s->sp = k; break;  /* LD #k8u, SP */
            }
            return consumed + s->lk_used;
        }
        if (hi8 == 0xF9) {
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            /* FCALL FAR: pushes XPC and the return PC unconditionally (FL_FAR). */
            if ((op & 0x80) != 0) {
                uint8_t new_xpc = (op & 0x7F) & 0x03;
                c54x_far_push(s, (uint16_t)(s->pc + 2));
                s->xpc = new_xpc;
                s->pc  = op2;
                return 0;
            }
            /* The condition is the low byte (binutils condition_codes[]), decoded by
             * c54x_cond_true(). */
            bool take = c54x_cond_true(s, (uint8_t)(op & 0x7F));
            if (take) {
                s->sp--;
                data_write(s, s->sp, (uint16_t)(s->pc + 2));
                s->pc = op2;
                return 0;
            }
            return consumed + s->lk_used;
        }
        /* FAxx encoding split per tic54x-opc.c: FA80-FAFF mask FF80 = FBD pmad (FAR branch delayed)
         * FA00-FA7F = various NEAR delayed ops (treated as branch). */
        if (hi8 == 0xFA) {
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            if ((op & 0x80) != 0) {
                /* FBD FAR delayed branch — XPC change, no push */
                uint8_t new_xpc = (op & 0x7F) & 0x03;
                s->xpc = new_xpc;
                s->delayed_pc  = op2;
                s->delay_slots = 2;
                return consumed + s->lk_used;
            }
            {
                uint8_t fa_sub = (op >> 4) & 0xF;
                if (fa_sub == 0x2 || fa_sub == 0x3) {
                    /* same extension as the BC F82x/F83x (BCTC_NORM / BCTC_ETENDU) */
                    static int fa_norm = -1, fa_etendu = -1;
                    if (fa_norm < 0) fa_norm =1;
                    if (fa_etendu < 0) fa_etendu =1;
                    bool fa_tc_strict =(g_prev_op & 0xFE00) == 0x6000 || (g_tc_fiable != 0) || (fa_norm && (g_prev_op & 0xFCFF) == 0xF48F) || (fa_etendu && ((g_prev_op & 0xFCF8) == 0xF4A8 || (g_prev_op & 0xFF00) == 0x9600 || (g_prev_op & 0xFF00) == 0x3400 || (((g_prev_op & 0xFE00) == 0x7600) && (g_prev2_op & 0xFE00) == 0x6000)));
                    fa_tc_strict = true;
                    if (fa_tc_strict) {
                        bool tc = (s->st0 & ST0_TC) != 0;
                        bool take = (fa_sub == 0x2) ? !tc : tc;  /* 2=NTC,3=TC */
                        if (take) {
                            s->delayed_pc  = op2;
                            s->delay_slots = 2;
                        }
                        return consumed + s->lk_used;
                    }
                }
            }
            /* Accumulator conditions are really evaluated, and the delay honoured. */
            {
                uint8_t _cc = (uint8_t)(op & 0x7F);
                if (_cc & 0x40) {
                    if (c54x_cond_true(s, _cc)) {
                        s->delayed_pc  = op2;
                        s->delay_slots = 2;
                    }
                    return consumed + s->lk_used;   /* not taken: fall through */
                }
            }
            {
                uint8_t _cc = (uint8_t)(op & 0x7F);
                if (((_cc & 0x0C) != 0) && !(_cc & 0x70)) {
                    if (c54x_cond_true(s, _cc)) {
                        s->delayed_pc  = op2;
                        s->delay_slots = 2;
                    }
                    return consumed + s->lk_used;
                }
            }
            /* NEAR FAxx fallback: simplified treat as branch (unchanged, proven-safe default for
             * every case not handled above). */
            s->pc = op2;
            return 0;
        }
        if (hi8 == 0xFB) {
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            /* FCALLD FAR: pushes XPC and the return PC+4 unconditionally (FL_FAR delayed). */
            if ((op & 0x80) != 0) {
                uint8_t new_xpc = (op & 0x7F) & 0x03;
                c54x_far_push(s, (uint16_t)(s->pc + 4));
                s->xpc = new_xpc;
                s->delayed_pc  = op2;
                s->delay_slots = 2;
                return consumed + s->lk_used;
            }
            /* Condition decoded from the low byte by c54x_cond_true(), as for CC above. */
            bool take = c54x_cond_true(s, (uint8_t)(op & 0x7F));
            if (take) {
                /* CCD is DELAYED: arm delay_slots=2 and delayed_pc, as CALLD (f274) does. */
                s->sp--;
                data_write(s, s->sp, (uint16_t)(s->pc + 4));
                s->delayed_pc  = op2;
                s->delay_slots = 2;
                return consumed + s->lk_used;
            }
            return consumed + s->lk_used;
        }
        /* FCxx: LD #k, 16, B */
        /* FCxx: RC cond / RET -- return conditional (1-word). */
        if (hi8 == 0xFC) {
            uint8_t cc = op & 0xFF;
            bool cond = false;
            if (cc == 0x00) cond = true; /* UNC */
            else if (cc & 0x40) {
                /* Accumulator condition */
                int64_t acc = (cc & 0x08) ? sext40(s->b) : sext40(s->a);
                uint8_t test = cc & 0x07;
                bool ov = (cc & 0x08) ? (s->st0 & ST0_OVB) : (s->st0 & ST0_OVA);   /* OVA bit 10, OVB bit 9 */
                if ((cc & 0x70) == 0x70) { cond = ov; s->st0 &= (cc & 0x08) ? ~ST0_OVB : ~ST0_OVA; }    /* AOV/BOV, cleared once tested */
                else if ((cc & 0x70) == 0x60) { cond = !ov; s->st0 &= (cc & 0x08) ? ~ST0_OVB : ~ST0_OVA; }  /* ANOV/BNOV */
                else {
                    switch (test) {
                    case 0x05: cond = (acc == 0); break;
                    case 0x04: cond = (acc != 0); break;  /* NEQ */
                    case 0x03: cond = (acc < 0); break;
                    case 0x07: cond = (acc <= 0); break;  /* LEQ */
                    case 0x06: cond = (acc > 0); break;
                    case 0x02: cond = (acc >= 0); break;  /* GEQ */
                    default: cond = true; break;
                    }
                }
            }
            else if ((cc & 0x30) == 0x30) cond = (s->st0 & ST0_TC) != 0;
            else if ((cc & 0x30) == 0x20) cond = !(s->st0 & ST0_TC);     /* NTC */
            else if ((cc & 0x0C) == 0x0C) cond = (s->st0 & ST0_C) != 0;
            else if ((cc & 0x0C) == 0x08) cond = !(s->st0 & ST0_C);
            else cond = true; /* unknown: take it */
            if (cond) {
                uint16_t ra = data_read(s, s->sp); s->sp++;
                if (g_vec28_tracing) {
                    g_vec28_trace_pops++;
                    if (s->sp >= (uint16_t)(g_vec28_sp_entry + 2)) {
                        g_vec28_tracing = false;
                    }
                }
                s->pc = ra;
                return 0;
            }
            return consumed + s->lk_used;
        }
        /* FDxx: LD #k, A (no shift) */
        if (hi8 == 0xFD) {
            int8_t k = (int8_t)(op & 0xFF);
            s->a = sext40((int64_t)k);
            return consumed + s->lk_used;
        }
        /* FExx: RCD cond / RETD -- return conditional delayed (1-word). */
        if (hi8 == 0xFE) {
            uint8_t cc = op & 0xFF;
            bool cond = false;
            if (cc == 0x00) cond = true; /* UNC */
            else if (cc & 0x40) {
                /* Accumulator condition */
                int64_t acc = (cc & 0x08) ? sext40(s->b) : sext40(s->a);
                uint8_t test = cc & 0x07;
                bool ov = (cc & 0x08) ? (s->st0 & ST0_OVB) : (s->st0 & ST0_OVA);   /* OVA bit 10, OVB bit 9 */
                if ((cc & 0x70) == 0x70) { cond = ov; s->st0 &= (cc & 0x08) ? ~ST0_OVB : ~ST0_OVA; }    /* AOV/BOV, cleared once tested */
                else if ((cc & 0x70) == 0x60) { cond = !ov; s->st0 &= (cc & 0x08) ? ~ST0_OVB : ~ST0_OVA; }  /* ANOV/BNOV */
                else {
                    switch (test) {
                    case 0x05: cond = (acc == 0); break;
                    case 0x04: cond = (acc != 0); break;  /* NEQ */
                    case 0x03: cond = (acc < 0); break;
                    case 0x07: cond = (acc <= 0); break;  /* LEQ */
                    case 0x06: cond = (acc > 0); break;
                    case 0x02: cond = (acc >= 0); break;  /* GEQ */
                    default: cond = true; break;
                    }
                }
            }
            else if ((cc & 0x30) == 0x30) cond = (s->st0 & ST0_TC) != 0;
            else if ((cc & 0x30) == 0x20) cond = !(s->st0 & ST0_TC);     /* NTC */
            else if ((cc & 0x0C) == 0x0C) cond = (s->st0 & ST0_C) != 0;
            else if ((cc & 0x0C) == 0x08) cond = !(s->st0 & ST0_C);
            else cond = true; /* unknown: take it */
            if (cond) {
                /* RCD is DELAYED: per SPRU172C the next 2 instructions after RCD execute before the
                 * return takes effect. */
                uint16_t ra = data_read(s, s->sp); s->sp++;
                s->delayed_pc  = ra;
                s->delay_slots = 2;
                if (g_vec28_tracing) {
                    g_vec28_trace_pops++;
                    if (s->sp >= (uint16_t)(g_vec28_sp_entry + 2)) {
                        g_vec28_tracing = false;
                    }
                }
                return consumed + s->lk_used;
            }
            return consumed + s->lk_used;
        }
        /* FFxx is XC 2,cond — handled above with FDxx. */
        goto unimpl;

    case 0xE:
        /* Exxxx: single-word ALU, status, misc */
        /* 0xE0-0xE3 IS NOT `CMPS`. */
        {
            if ((op & 0xFC00) == 0xE000) {
                if (hi8 == 0xE0) {
                    uint16_t pmad0 = prog_fetch(s, s->pc + 1);
                    consumed = 2;
                    int xmod = (op >> 6) & 0x03;
                    int xar  = ((op >> 4) & 0x03) + 2;
                    int ymod = (op >> 2) & 0x03;
                    int yar  = ( op       & 0x03) + 2;

                    {
                        /* pmad auto-increment: a second `rpt ; firs` at the SAME site must restart
                         * from pmad instead of continuing at _fpm+1. */
                        static uint16_t _fpm = 0;
                        if (!s->rpt_active || s->rpt_fresh) { _fpm = pmad0; s->rpt_fresh = false; }
                        else                                { _fpm++; }

                        uint16_t xv = data_read(s, s->ar[xar]);
                        uint16_t yv = data_read(s, s->ar[yar]);
                        int16_t  coef = (int16_t)prog_fetch(s, _fpm);

                        int64_t prod = (int64_t)(int16_t)((s->a >> 16) & 0xFFFF)
                                     * (int64_t)coef;
                        if (s->st1 & ST1_FRCT) prod <<= 1;
                        s->b = sext40(s->b + prod);
                        s->a = sext40(((int64_t)(int16_t)xv
                                     + (int64_t)(int16_t)yv) << 16);
                    }
                    c54x_par_postmod(s, xar, xmod);
                    c54x_par_postmod(s, yar, ymod);
                    return consumed + s->lk_used;
                }
                if (hi8 == 0xE3) {
                    int xmod = (op >> 6) & 0x03, xar = ((op >> 4) & 0x03) + 2;
                    int ymod = (op >> 2) & 0x03, yar = ( op       & 0x03) + 2;
                    uint16_t xv = data_read(s, s->ar[xar]);
                    uint16_t yv = data_read(s, s->ar[yar]);
                    int64_t ah = (s->a >> 16) & 0x1FFFF;
                    if (ah & 0x10000) ah -= 0x20000;
                    s->b = sext40(s->b + (ah < 0 ? -ah : ah));
                    int sxm = (s->st1 & ST1_SXM) != 0;
                    int64_t x40 = (sxm ? (int64_t)(int16_t)xv : (int64_t)xv) << 16;
                    int64_t y40 = (sxm ? (int64_t)(int16_t)yv : (int64_t)yv) << 16;
                    c54x_carry_sub40(s, x40, y40);
                    s->a = sext40(x40 - y40);
                    c54x_par_postmod(s, xar, xmod);
                    c54x_par_postmod(s, yar, ymod);
                    return consumed + s->lk_used;
                }
                /* LMS Xmem,Ymem (binutils 0xE100/0xFF00, 1 word). */
                if (hi8 == 0xE1) {
                    int xmod = (op >> 6) & 0x03, xar = ((op >> 4) & 0x03) + 2;
                    int ymod = (op >> 2) & 0x03, yar = ( op       & 0x03) + 2;
                    uint16_t xv = data_read(s, s->ar[xar]);
                    uint16_t yv = data_read(s, s->ar[yar]);
                    int64_t xs = (s->st1 & ST1_SXM) ? (int64_t)(int16_t)xv : (int64_t)xv;
                    int64_t ra = sext40(s->a + (xs << 16) + 0x8000);
                    int64_t p  = (int64_t)(int16_t)xv * (int64_t)(int16_t)yv;
                    if (s->st1 & ST1_FRCT) p <<= 1;
                    int64_t rb = sext40(s->b + p);
                    if (ra != sat32(ra)) { s->st0 |= ST0_OVA; if (s->st1 & ST1_OVM) ra = sat32(ra); }
                    if (rb != sat32(rb)) { s->st0 |= ST0_OVB; if (s->st1 & ST1_OVM) rb = sat32(rb); }
                    s->a = ra; s->b = rb;
                    c54x_par_postmod(s, xar, xmod);
                    c54x_par_postmod(s, yar, ymod);
                    return consumed + s->lk_used;
                }
                return consumed + s->lk_used;
            }
        }
        if ((op & 0xFE00) == 0xEA00) {
            /* EAxx: LD #k9, DP — Load Data Page pointer (1-word). */
            uint16_t k9 = op & 0x01FF;
            s->st0 = (s->st0 & ~ST0_DP_MASK) | k9;
            return consumed + s->lk_used;
        }
        if (hi8 == 0xEC) {
            /* ECxx: RPT #k8u — repeat next instruction k8u+1 times. */
            s->rpt_count = op & 0xFF;
            s->rpt_active = true; s->rpt_fresh = true;
            s->pc += 1;
            return 0;
        }
        if (hi8 == 0xE5) {
            uint8_t xnib = (op >> 4) & 0xF;
            uint8_t ynib = op & 0xF;
            int xar = (xnib & 0x3) + 2;
            int yar = (ynib & 0x3) + 2;
            int xmod = (xnib & 0xC) >> 2;
            int ymod = (ynib & 0xC) >> 2;
            uint16_t xa = s->ar[xar];
            uint16_t ya = s->ar[yar];
            uint16_t v = data_read(s, xa);
            data_write(s, ya, v);
            /* Post-modify both ARs per their mod field */
            switch (xmod) {
                case 0: break;
                case 1: s->ar[xar] = xa - 1; break;   /* AR- */
                case 2: s->ar[xar] = xa + 1; break;   /* AR+ */
                case 3: s->ar[xar] = c54x_circ_ref(xa, +(int16_t)s->ar[0], s->bk); break; /* AR+0% circular, modulo BK */
            }
            switch (ymod) {
                case 0: break;
                case 1: s->ar[yar] = ya - 1; break;
                case 2: s->ar[yar] = ya + 1; break;
                case 3: s->ar[yar] = c54x_circ_ref(ya, +(int16_t)s->ar[0], s->bk); break; /* AR+0% circular, modulo BK */
            }
            return consumed + s->lk_used;
        }
        /* ST src,Ymem || LD Xmem,T encoding 111001S0 XXXXYYYY = 0xE400 mask 0xFD00 (so 0xE4xx AND
         * 0xE6xx, with b8 = 0) */
        if ((op & 0xFD00) == 0xE400) {
            int s_acc = (op >> 9) & 1;
            int xmod  = (op >> 6) & 3;
            int xar   = ((op >> 4) & 3) + 2;
            int ymod  = (op >> 2) & 3;
            int yar   = ( op       & 3) + 2;
            uint16_t yaddr = s->ar[yar];
            uint16_t xval  = data_read(s, s->ar[xar]);
            int64_t  sv    = s_acc ? s->b : s->a;
            int      ash   = asm_shift(s);
            int64_t  sh    = st_sat(s, (ash >= 0) ? (sv << ash) : (sv >> (-ash)));

            data_write(s, yaddr, (uint16_t)((sh >> 16) & 0xFFFF));
            s->t = xval;                      /* LD Xmem, T */
            c54x_par_postmod(s, xar, xmod);
            c54x_par_postmod(s, yar, ymod);
            return consumed + s->lk_used;
        }
        if (hi8 == 0xE7) {
            /* E7xx: MVMM mmrx, mmry (per tic54x-opc.c) 1-word, 2-cycle, MMR-to-MMR move using a
             * constrained set (MMRX/MMRY operand types). */
            int src = (op >> 4) & 0xF;
            int dst = op & 0xF;
            uint16_t val;
            if (src <= 7) val = s->ar[src];
            else if (src == 8) val = s->sp;
            else val = data_read(s, src + 0x10);
            if (dst <= 7) s->ar[dst] = val;
            else if (dst == 8) {  s->sp = val; }  /* MVMM SP-dest */
            else data_write(s, dst + 0x10, val);
            return consumed + s->lk_used;
        }
        if (hi8 == 0xE8 || hi8 == 0xE9) {
            /* E8xx/E9xx: LD #k8u, dst — Load 8-bit unsigned immediate (1-word). */
            int dst = (op >> 8) & 1;
            uint8_t k = op & 0xFF;
            /* K is an 8-bit UNSIGNED short immediate whatever SXM says: SPRU172C example LD #248, B
             * gives B = 00 0000 00F8. */
            int64_t v = (int64_t)k;
            /* Per SPRU172C, LD #k8 loads the immediate into the LOW bits (sext40(v)), not v<<16. */
            int64_t _ldv =v;
            if (dst) s->b = sext40(_ldv);
            else     s->a = sext40(_ldv);
            return consumed + s->lk_used;
        }
        if (hi8 == 0xE1) {
            /* E1xx: single-word acc ops — NEG, ABS, CMPL, SAT, EXP, etc. */
            uint8_t sub = op & 0xFF;
            switch (sub) {
            case 0xE0: s->a = ~s->a; s->a = sext40(s->a); break;
            case 0xE1: s->b = ~s->b; s->b = sext40(s->b); break;
            case 0xE2: s->a = -s->a; s->a = sext40(s->a); break;
            case 0xE3: s->b = -s->b; s->b = sext40(s->b); break;
            case 0xE4: if (s->st0 & ST0_OVA) s->a =(s->a < 0) ? (-2147483648) : 0x7FFFFFFFLL; break;
            case 0xE5: if (s->st0 & ST0_OVB) s->b =(s->b < 0) ? (-2147483648) : 0x7FFFFFFFLL; break;
            case 0xE8: s->a = (s->a < 0) ? -s->a : s->a; s->a = sext40(s->a); break;
            case 0xE9: s->b = (s->b < 0) ? -s->b : s->b; s->b = sext40(s->b); break;
            case 0xEA: { uint16_t c = s->st0 & ST0_C ? 1 : 0; if (s->a & 1) s->st0 |= ST0_C; else s->st0 &= ~ST0_C; s->a = (s->a >> 1) | ((int64_t)c << 39); s->a = sext40(s->a); } break;
            case 0xEB: { uint16_t c = s->st0 & ST0_C ? 1 : 0; if (s->a & ((int64_t)1<<39)) s->st0 |= ST0_C; else s->st0 &= ~ST0_C; s->a = (s->a << 1) | c; s->a = sext40(s->a); } break;
            default:
                break;
            }
            return consumed + s->lk_used;
        }
        if (hi8 == 0xEF) {
            /* EFxx: RPTZ dst, #lk — Zero accumulator and repeat (2 words) Per SPRU172C: dst = 0;
             * RPT #lk Encoding: 1110 1111 xxxx xxxx + lk_word */
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            int rptz_dst = (op >> 0) & 1;
            if (rptz_dst) s->b = 0; else s->a = 0;
            s->rpt_count = op2;
            s->rpt_active = true; s->rpt_fresh = true;
            s->pc += 2;
            return 0;
        }
        if (hi8 == 0xEB) {
            /* EBxx: RPTB[D] pmad — Block repeat (2 words) Per SPRU172C: REA = pmad, RSA = PC+2,
             * BRAF=1 */
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            s->rea = op2;
            s->rsa = (uint16_t)(s->pc + 2);
            s->rptb_active = true;
            s->st1 |= ST1_BRAF;
            return consumed + s->lk_used;
        }
        if (hi8 == 0xE6) {
            /* E6xx: SFTA/SFTL acc, #shift (single-word immediate shift) */
            int shift = op & 0x1F;
            if (shift & 0x10) shift |= ~0x1F;  /* sign extend 5-bit */
            int dst = (op >> 5) & 1;
            int logical = (op >> 6) & 1;
            int64_t *acc = dst ? &s->b : &s->a;
            if (logical) {
                uint64_t u = (uint64_t)(*acc) & 0xFFFFFFFFFFULL;
                if (shift >= 0) *acc = sext40((int64_t)(u << shift));
                else            *acc = sext40((int64_t)(u >> (-shift)));
            } else {
                if (shift >= 0) *acc = sext40(*acc << shift);
                else            *acc = sext40(*acc >> (-shift));
            }
            return consumed + s->lk_used;
        }
        if (hi8 == 0xEE) {
            /* FRAME #k8 — stack-frame pointer adjust: SP = SP + sign_ext(k8). */
            int8_t k = (int8_t)(op & 0xFF);
            s->sp = (uint16_t)(s->sp + k);
            return consumed + s->lk_used;
        }
        if ((op & 0xFFE0) == 0xED00) {
            /* ED00-ED1F: LD #k5, ASM — load 5-bit immediate into ASM field of ST1. */
            uint8_t k5 = op & 0x1F;
            s->st1 = (s->st1 & ~ST1_ASM_MASK) | k5;
            return consumed + s->lk_used;
        }
        if (hi8 == 0xED) {
            /* EDxx (not ED00-ED1F): BCD pmad, cond (conditional branch delayed, 2 words) */
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            uint8_t cond = op & 0xFF;
            bool take = false;
            if (cond == 0x00) take = true;            /* UNC */
            else if (cond == 0x08) take = (s->b < 0);
            else if (cond == 0x02) take = (s->a != 0);
            else if (cond == 0x0A) take = (s->b != 0);
            else if (cond == 0x03) take = (s->a == 0);
            else if (cond == 0x0B) take = (s->b == 0);
            else if (cond == 0x04) take = (s->a > 0);
            else if (cond == 0x0C) take = (s->b > 0);
            else if (cond == 0x40) take = (s->st0 & ST0_TC) != 0;
            else if (cond == 0x41) take = !(s->st0 & ST0_TC);
            else take = true;
            if (take) { s->pc = op2; return 0; }
            return consumed + s->lk_used;
        }
        goto unimpl;

    case 0x6: case 0x7:
        /* 7Exx: READA Smem — read prog[A_low] → data[Smem] Per tic54x-opc.c: reada 0x7E00 mask
         * 0xFF00 (1 word). */
        if (hi8 == 0x7E) {
            addr = resolve_smem(s, op, &ind);
            static uint8_t reada_page;
            uint16_t psrc;
            if (!s->rpt_active || s->rpt_fresh) {
                psrc = (uint16_t)(s->a & 0xFFFF);
                reada_page = (uint8_t)((s->a >> 16) & 0x7F);
                s->rpt_fresh = false;
            } else {
                psrc = s->mvpd_src;
            }
            uint16_t v;
            {
                const uint8_t xpc_avant = s->xpc;
                s->xpc = reada_page;
                v = prog_read(s, psrc);
                s->xpc = xpc_avant;
            }
            data_write(s, addr, v);
            s->mvpd_src = psrc + 1;
            return consumed + s->lk_used;
        }
        /* 7Fxx: WRITA Smem — write data[Smem] → prog[A_low] (mirror of READA) */
        if (hi8 == 0x7F) {
            addr = resolve_smem(s, op, &ind);
            uint16_t pdst = s->rpt_active ? s->mvpd_src : (uint16_t)(s->a & 0xFFFF);
            prog_write(s, pdst, data_read(s, addr));
            s->mvpd_src = pdst + 1;
            return consumed + s->lk_used;
        }
        /* 6Dxx: MAR Smem — modify address register (side effects only) */
        if (hi8 == 0x6D) {
            addr = resolve_smem(s, op, &ind);
            /* MAR only modifies AR via addressing mode, no data access */
            return consumed + s->lk_used;
        }
        /* 76xx: ST #lk, Smem (2 or 3 words) — store 16-bit literal to data memory. */
        if (hi8 == 0x76) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            consumed = 2;
            data_write(s, addr, op2);
            return consumed + s->lk_used;
        }
        /* 77xx: STM #lk, MMR (2 words) */
        if (hi8 == 0x77) {
            uint8_t mmr = resolve_mmr(s, op);   /* direct or *ARx / *ARx- / *ARx+ */
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            data_write(s, mmr, op2);
            return consumed + s->lk_used;
        }
        /* @BEQUILLE — 0x72 MVDM stays mis-decoded (generic STL fallthrough). */
        /* PORTR 0x74 / PORTW 0x75 are 3 words when Smem is absolute. */
        if ((op & 0xFF00) == 0x7500) {        /* PORTW Smem, PA */
            addr = resolve_smem(s, op, &ind); /* applies the AR post-modify, sets lk_used when absolute */
            uint16_t pa = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            /* RIF (calypso_rif.c): SPCR/SPCX/DXR are really written. */
            if (calypso_a5_portw(s, pa, data_read(s, addr))) {
                consumed = 2;
                return consumed + s->lk_used;
            }
            if (calypso_rif_portw(s, pa, data_read(s, addr))) {
                consumed = 2;
                return consumed + s->lk_used;
            }
            {
                uint16_t wv = data_read(s, addr);
                if (calypso_rhea_dma_xio(true, pa, &wv, s->pc)) {
                    consumed = 2;
                    return consumed + s->lk_used;
                }
                if (calypso_xio_misc(true, pa, &wv, s->pc)) {
                    consumed = 2;
                    return consumed + s->lk_used;
                }
            }
            (void)pa; (void)addr;             /* any other port: not modelled */
            consumed = 2;                     /* opcode + PA */
            return consumed + s->lk_used;
        }
        if ((op & 0xFF00) == 0x7400) {        /* PORTR PA, Smem */
            addr = resolve_smem(s, op, &ind);
            uint16_t pa = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            {
                uint16_t rv;
                if (calypso_a5_portr(s, pa, &rv)) {
                    data_write(s, addr, rv);
                    consumed = 2;
                    return consumed + s->lk_used;
                }
                if (calypso_rif_portr(s, pa, &rv)) {
                    data_write(s, addr, rv);
                    consumed = 2;
                    return consumed + s->lk_used;
                }
                /* DMA window as seen from the DSP (XIO:FC00..FCFF, CAL207 §11.1). */
                rv = 0;
                if (calypso_rhea_dma_xio(false, pa, &rv, s->pc)) {
                    data_write(s, addr, rv);
                    consumed = 2;
                    return consumed + s->lk_used;
                }
                rv = 0;
                if (calypso_xio_misc(false, pa, &rv, s->pc)) {
                    data_write(s, addr, rv);
                    consumed = 2;
                    return consumed + s->lk_used;
                }
            }
            (void)pa; (void)addr;
            consumed = 2;
            return consumed + s->lk_used;
        }

        /* 0x73xx: MVMD MMR,dmad — MMR -> data[dmad], 2 words, the SAVE direction. */
        if ((op & 0xFF00) == 0x7300) {
            int mmr = op & 0x7F;
            uint16_t dmad = prog_fetch(s, s->pc + 1);
            data_write(s, dmad, data_read(s, mmr));
            consumed = 2;
            return consumed + s->lk_used;
        }

        /* 0x70xx: MVKD dmad,Smem — data[dmad] -> data[Smem]. */
        if ((op & 0xFF00) == 0x7000) {
            uint16_t dmad = prog_fetch(s, s->pc + 1);
            int mode = (op & 0x80) ? ((op >> 3) & 0x0F) : -1;
            uint16_t smem_addr;
            s->lk_used = false;
            if (mode >= 0xC) dmad = prog_fetch(s, s->pc + 2);
            if (mode >= 0xC) {
                uint16_t lk =prog_fetch(s, s->pc + 1);
                int nar = op & 0x07;
                if (mode == 0xC) {                      /* ARx(lk), no modify */
                    smem_addr = (uint16_t)(s->ar[nar] + lk);
                } else if (mode == 0xD || mode == 0xE) { /* +ARx(lk)[%] premod */
                    s->ar[nar] = (uint16_t)(s->ar[nar] + lk);
                    smem_addr = s->ar[nar];
                } else {                                 /* 0xF: *(lk) absolute */
                    smem_addr = lk;
                }
                s->st0 = (s->st0 & ~ST0_ARP_MASK) | (nar << ST0_ARP_SHIFT);
                s->lk_used = true;
            } else {                           /* direct or non-absolute indirect */
                smem_addr = resolve_smem(s, op, &ind);  /* plus the AR post-modify */
            }
            /* SPRU172C MVKD: dmad -> DAR; under RPT, DAR + 1 after each transfer ("move consecutive
             * words"). */
            if (s->rpt_active) {
                if (s->rpt_fresh) s->rpt_fresh = false; else dmad = s->mvpd_src;
                s->mvpd_src = (uint16_t)(dmad + 1);
            }
            data_write(s, smem_addr, data_read(s, dmad));
            consumed = 2;
            return consumed + (s->lk_used ? 1 : 0);
        }

        /* 0x71xx: MVDK Smem,dmad — data[Smem] -> data[dmad], the mirror of MVKD. */
        if ((op & 0xFF00) == 0x7100) {
            uint16_t dmad = prog_fetch(s, s->pc + 1);
            int mode = (op & 0x80) ? ((op >> 3) & 0x0F) : -1;
            uint16_t smem_addr;
            s->lk_used = false;
            if (mode >= 0xC) dmad = prog_fetch(s, s->pc + 2);
            if (mode >= 0xC) {
                uint16_t lk =prog_fetch(s, s->pc + 1);
                int nar = op & 0x07;
                if (mode == 0xC) {                      /* ARx(lk), no modify */
                    smem_addr = (uint16_t)(s->ar[nar] + lk);
                } else if (mode == 0xD || mode == 0xE) { /* +ARx(lk)[%] premod */
                    s->ar[nar] = (uint16_t)(s->ar[nar] + lk);
                    smem_addr = s->ar[nar];
                } else {                                 /* 0xF: *(lk) absolute */
                    smem_addr = lk;
                }
                s->st0 = (s->st0 & ~ST0_ARP_MASK) | (nar << ST0_ARP_SHIFT);
                s->lk_used = true;
            } else {                           /* direct or non-absolute indirect */
                smem_addr = resolve_smem(s, op, &ind);  /* +post-modify AR */
            }
            if (s->rpt_active) {
                if (s->rpt_fresh) s->rpt_fresh = false; else dmad = s->mvpd_src;
                s->mvpd_src = (uint16_t)(dmad + 1);
            }
            data_write(s, dmad, data_read(s, smem_addr));   /* MVDK : dmad <- Smem */
            consumed = 2;
            return consumed + (s->lk_used ? 1 : 0);
        }

        if ((op & 0xFF00) == 0x7200) {       /* MVDM dmad, MMR */
            uint16_t dmad = prog_fetch(s, s->pc + 1);
            uint16_t mmr  = op & 0x00FF;
            data_write(s, mmr, data_read(s, dmad));
            consumed = 2;
            return consumed;
        }
        if ((op & 0xFF00) == 0x7300) {       /* MVMD MMR, dmad */
            uint16_t dmad = prog_fetch(s, s->pc + 1);
            uint16_t mmr  = op & 0x00FF;
            data_write(s, dmad, data_read(s, mmr));
            consumed = 2;
            return consumed;
        }

        /* 0x7C MVPD pmad,Smem (Smem <- Pmem(pmad)) and 0x7D MVDP Smem,pmad (Pmem(pmad) <- Smem). */
        if ((op & 0xFE00) == 0x7C00) {
            addr = resolve_smem(s, op, &ind);
            uint16_t pmad = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            uint16_t padr;
            if (!s->rpt_active || s->rpt_fresh) { padr = pmad; s->rpt_fresh = false; }
            else padr = s->mvpd_src;
            if (hi8 == 0x7C) data_write(s, addr, prog_read(s, padr));   /* MVPD */
            else             prog_write(s, padr, data_read(s, addr));   /* MVDP */
            s->mvpd_src = (uint16_t)(padr + 1);
            consumed = 2;
            return consumed + s->lk_used;
        }

        /* LD / ST operations */
        if ((op & 0xF800) == 0x7000) {
            /* 70xx: STL src, Smem */
            int src_acc = (op >> 9) & 1;
            addr = resolve_smem(s, op, &ind);
            int64_t acc = st_sat(s, src_acc ? s->b : s->a);
            data_write(s, addr, (uint16_t)(acc & 0xFFFF));
            return consumed + s->lk_used;
        }
        if ((op & 0xFC00) == 0x7800) {
            addr = resolve_smem(s, op, &ind);
            uint16_t pmad = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            consumed = 2;
            uint16_t psrc;
            if (!s->rpt_active || s->rpt_fresh) { psrc = pmad; s->rpt_fresh = false; }
            else psrc = s->mvpd_src;
            uint16_t sval = data_read(s, addr);
            int64_t prod = (int64_t)(int16_t)sval * (int64_t)(int16_t)prog_fetch(s, psrc);
            if (s->st1 & ST1_FRCT) prod <<= 1;
            if (op & 0x0100) s->b = sext40(s->b + prod);
            else             s->a = sext40(s->a + prod);
            s->t = sval;
            if (op & 0x0200) data_write(s, (uint16_t)(addr + 1), sval);   /* MACD */
            s->mvpd_src = (uint16_t)(psrc + 1);
            return consumed + s->lk_used;
        }
        if ((op & 0xF800) == 0x7800) {
            /* 78xx-7Fxx: STH src, Smem Note: BANZ (0x78xx per doc) shares this range but is handled
             * via F84x (BANZ with condition) in the F8xx group. */
            int src_acc = (op >> 9) & 1;
            addr = resolve_smem(s, op, &ind);
            int64_t acc = st_sat(s, src_acc ? s->b : s->a);
            data_write(s, addr, (uint16_t)((acc >> 16) & 0xFFFF));
            return consumed + s->lk_used;
        }
        /* 0x6000-0x60FF: CMPM Smem, lk (compare memory with long immediate) Per tic54x-opc.c: {
         * "cmpm", 2,2,2, 0x6000, 0xFF00 } Sets TC = (data[Smem] == lk). */
        if ((op & 0xFF00) == 0x6000) {
            addr = resolve_smem(s, op, &ind);
            uint16_t cmp_val = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            uint16_t mem_val = data_read(s, addr);
            if (mem_val == cmp_val) s->st0 |= ST0_TC;
            else                    s->st0 &= ~ST0_TC;
            consumed = 2;  /* opcode + cmp_val (smem extra lk added via lk_used) */
            return consumed + s->lk_used;
        }
        /* 0x6100-0x61FF: BITF Smem, lk — bit-field test, TC = (Smem & lk)!=0 */
        if ((op & 0xFF00) == 0x6100) {
            addr = resolve_smem(s, op, &ind);
            uint16_t mask = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            uint16_t mem_val = data_read(s, addr);
            if (mem_val & mask) s->st0 |= ST0_TC;
            else                s->st0 &= ~ST0_TC;
            bool tc_after = (s->st0 & ST0_TC) != 0;
            consumed = 2;
            /* BITF instrumentation: does BITF really set TC? */
            return consumed + s->lk_used;
        }
        if ((op & 0xF800) == 0x6000 && (op & 0x0600) != 0) {
            addr = resolve_smem(s, op, &ind);
            uint16_t lk = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            consumed = 2;
            uint16_t sval = data_read(s, addr);
            int64_t prod = (int64_t)(int16_t)sval * (int64_t)(int16_t)lk;
            if (s->st1 & ST1_FRCT) prod <<= 1;
            if ((op & 0xFE00) == 0x6200) {                    /* mpy */
                if (op & 0x0100) s->b = sext40(prod); else s->a = sext40(prod);
            } else {                                          /* mac 0x64..0x67 */
                int64_t base = (op & 0x0200) ? s->b : s->a;
                if (op & 0x0100) s->b = sext40(base + prod); else s->a = sext40(base + prod);
            }
            s->t = sval;
            return consumed + s->lk_used;
        }
        if ((op & 0xF800) == 0x6000) {
            /* 60xx-67xx: LD Smem, dst (other variants — fallback) */
            int dst_acc = (op >> 9) & 1;
            int shift = (op >> 8) & 1;
            addr = resolve_smem(s, op, &ind);
            uint16_t val = data_read(s, addr);
            int64_t v = (s->st1 & ST1_SXM) ? (int16_t)val : val;
            if (shift) v <<= 16;  /* LD Smem, 16, dst */
            if (dst_acc) s->b = sext40(v); else s->a = sext40(v);
            return consumed + s->lk_used;
        }
        if ((op & 0xFF00) == 0x6800) {
            /* ANDM #lk, Smem */
            addr = resolve_smem(s, op, &ind);
            uint16_t lk = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            uint16_t v = data_read(s, addr);
            data_write(s, addr, v & lk);
            consumed = 2;
            return consumed + s->lk_used;
        }
        if ((op & 0xFF00) == 0x6900) {
            /* ORM #lk, Smem */
            addr = resolve_smem(s, op, &ind);
            uint16_t lk = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            uint16_t v = data_read(s, addr);
            data_write(s, addr, v | lk);
            consumed = 2;
            return consumed + s->lk_used;
        }
        if ((op & 0xFF00) == 0x6A00) {
            /* XORM #lku, Smem */
            addr = resolve_smem(s, op, &ind);
            uint16_t lku = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            uint16_t v = data_read(s, addr);
            data_write(s, addr, v ^ lku);
            consumed = 2;
            return consumed + s->lk_used;
        }
        if ((op & 0xFF00) == 0x6B00) {
            /* ADDM #lk, Smem — add signed lk to memory (wrap mod 2^16) */
            addr = resolve_smem(s, op, &ind);
            int16_t lk = (int16_t)prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            uint16_t v = data_read(s, addr);
            uint16_t res = (uint16_t)((int16_t)v + lk);
            /* SPRU172C ADDM: "Affected by OVM and SXM". */
            if (((s->st1 & ST1_OVM) != 0)) {
                int32_t a = (s->st1 & ST1_SXM) ? (int32_t)(int16_t)v  : (int32_t)v;
                int32_t b = (s->st1 & ST1_SXM) ? (int32_t)lk : (int32_t)(uint16_t)lk;
                int32_t r = a + b;
                if (r > 0x7FFF) res = 0x7FFF;
                else if (r < -0x8000) res = 0x8000;
            }
            data_write(s, addr, res);
            consumed = 2;
            return consumed + s->lk_used;
        }
        if ((op & 0xFF00) == 0x6C00) {
            /* lk-indexed Sind (MOD 12..15, e.g. */
            /* BANZ pmad, Sind — branch if ARx (selected by ARF in op[2:0]) is non-zero. */
            int nar = op & 0x07;
            uint16_t pre = s->ar[nar];
            uint16_t ea = resolve_smem(s, op, &ind);
            uint16_t pmad = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            pre = c54x_banz_value(op, pre, ea);
            consumed = 2;
            if (pre != 0) {
                s->pc = pmad;
                return 0;
            }
            return consumed + s->lk_used;
        }
        if ((op & 0xFF00) == 0x6E00) {
            /* BANZD pmad, Sind — delayed BANZ (2 slots after the 2-word op). */
            int nar = op & 0x07;
            uint16_t pre = s->ar[nar];
            uint16_t ea = resolve_smem(s, op, &ind);
            uint16_t pmad = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            pre = c54x_banz_value(op, pre, ea);
            consumed = 2;
            if (pre != 0) {
                s->delayed_pc  = pmad;
                s->delay_slots = 2;
            }
            return consumed + s->lk_used;
        }
        /* 0x6F00-0x6FFF: Extended ADD/SUB/LD/STH/STL Smem, SHIFT, DST/SRC (2-word). */
        if ((op & 0xFF00) == 0x6F00) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1 + (s->lk_used ? 1 : 0));
            int sub = (op2 >> 5) & 0x7;
            int shift_raw = op2 & 0x1F;
            int shift = (shift_raw & 0x10) ? (shift_raw - 32) : shift_raw;
            int dst_b = (op2 >> 8) & 1;   /* bit 8 = DST/SRC1 */
            int src_b = (op2 >> 9) & 1;   /* bit 9 = SRC (ADD/SUB only) */
            consumed = 2;

            switch (sub) {
            case 0: { /* ADD Smem,SHIFT,SRC,[DST]: DST = SRC + (data[Smem]<<shift) */
                uint16_t mv = data_read(s, addr);
                int64_t v = (s->st1 & ST1_SXM) ? (int64_t)(int16_t)mv : (int64_t)mv;
                v = (shift >= 0) ? (v << shift) : (v >> (-shift));
                int64_t src = src_b ? s->b : s->a;
                int64_t result = sext40(src + v);
                if (dst_b) s->b = result; else s->a = result;
                break;
            }
            case 1: { /* SUB Smem,SHIFT,SRC,[DST]: DST = SRC - (data[Smem]<<shift) */
                uint16_t mv = data_read(s, addr);
                int64_t v = (s->st1 & ST1_SXM) ? (int64_t)(int16_t)mv : (int64_t)mv;
                v = (shift >= 0) ? (v << shift) : (v >> (-shift));
                int64_t src = src_b ? s->b : s->a;
                int64_t result = sext40(src - v);
                if (dst_b) s->b = result; else s->a = result;
                break;
            }
            case 2: { /* LD Smem,SHIFT,DST: DST = data[Smem] << shift (SXM-aware) */
                uint16_t mv = data_read(s, addr);
                int64_t v = (s->st1 & ST1_SXM) ? (int64_t)(int16_t)mv : (int64_t)mv;
                v = (shift >= 0) ? (v << shift) : (v >> (-shift));
                if (dst_b) s->b = sext40(v); else s->a = sext40(v);
                break;
            }
            case 3: { /* STH SRC1,SHIFT,Smem: data[Smem] = (SRC1 high 16) << shift */
                int64_t src = dst_b ? s->b : s->a;
                int16_t high = (int16_t)((src >> 16) & 0xFFFF);
                int64_t shifted = (shift >= 0) ? ((int64_t)high << shift)
                                               : ((int64_t)high >> (-shift));
                data_write(s, addr, (uint16_t)(shifted & 0xFFFF));
                break;
            }
            case 4: { /* STL SRC1,SHIFT,Smem: data[Smem] = (SRC1 low) << shift */
                int64_t src = dst_b ? s->b : s->a;
                int64_t shifted = st_sat(s, (shift >= 0) ? (src << shift) : (src >> (-shift)));
                data_write(s, addr, (uint16_t)(shifted & 0xFFFF));
                break;
            }
            default:
                break;
            }
            return consumed + s->lk_used;
        }
        if ((op & 0xF800) == 0x6800) {
            addr = resolve_smem(s, op, &ind);
            s->t = data_read(s, addr);
            return consumed + s->lk_used;
        }
        goto unimpl;

    case 0x1: {
        addr = resolve_smem(s, op, &ind);
        int dst = (op >> 8) & 1;
        int sub = (op >> 9) & 0x07;  /* selects LD/LDU/LD,TS/LDR within case 1 */
        uint16_t val = data_read(s, addr);
        int64_t v;
        switch (sub) {
        case 0x0:  /* 0x1000: LD Smem, DST — signed (SXM honoured) */
            v = (s->st1 & ST1_SXM) ? (int16_t)val : (uint16_t)val;
            break;
        case 0x1: { /* 0x1200: LDU Smem, DST — always zero-extended */
            v = (uint16_t)val;
            break;
        }
        case 0x2: { /* 0x1400: LD Smem, TS, DST — shift by T[5:0] (signed) */
            int8_t ts = (int8_t)((s->t & 0x3F) | ((s->t & 0x20) ? 0xC0 : 0));
            int64_t base = (s->st1 & ST1_SXM) ? (int16_t)val : (uint16_t)val;
            v = (ts >= 0) ? (base << ts) : (base >> -ts);
            break;
        }
        case 0x3: { /* 0x1600: LDR Smem, DST — load with rounding (+0x8000) */
            v = (s->st1 & ST1_SXM) ? (int16_t)val : (uint16_t)val;
            v = (v << 16) + 0x8000;
            /* SPRU172C LDR : (Smem)<<16 + 2^15 -> dst, example LDR *AR1,A gives A = 00 FEDC 8000 :
             * the 2^15 stays in bit 15 (as for RND and LMS). */
              /* clear low 16 after rounding */
            if (dst) s->b = sext40(v); else s->a = sext40(v);
            return consumed + s->lk_used;
        }
        /* sub 4..7 are the LOGICAL half of the family; without them they fall into the `default`
         * below and execute as a LD. */
        case 0x4: { /* 0x1800: AND Smem, src — src = src & Smem */
            uint64_t cur = (uint64_t)(dst ? s->b : s->a) & 0xFFFFFFFFFFULL;
            uint64_t r = cur & (uint64_t)(uint16_t)val;
            if (dst) s->b = sext40((int64_t)r); else s->a = sext40((int64_t)r);
            return consumed + s->lk_used;
        }
        case 0x5: { /* 0x1A00: OR Smem, src — src = src | Smem */
            uint64_t cur = (uint64_t)(dst ? s->b : s->a) & 0xFFFFFFFFFFULL;
            uint64_t r = cur | (uint64_t)(uint16_t)val;
            if (dst) s->b = sext40((int64_t)r); else s->a = sext40((int64_t)r);
            return consumed + s->lk_used;
        }
        case 0x6: { /* 0x1C00: XOR Smem, src — src = src ^ Smem */
            uint64_t cur = (uint64_t)(dst ? s->b : s->a) & 0xFFFFFFFFFFULL;
            uint64_t r = cur ^ (uint64_t)(uint16_t)val;
            if (dst) s->b = sext40((int64_t)r); else s->a = sext40((int64_t)r);
            return consumed + s->lk_used;
        }
        case 0x7: { /* 0x1E00: SUBC Smem, src — conditional subtract (division) */
            int64_t src = dst ? sext40((int64_t)s->b) : sext40((int64_t)s->a);
            int64_t d = src - ((int64_t)(uint16_t)val << 15);
            int64_t r = (d >= 0) ? ((d << 1) + 1) : (src << 1);
            /* SPRU172C: SUBC "Affects C" -- C = 1 when the subtraction is positive or zero (manual
             * examples: 4 - 1<<15 -> C=0; RPT #15 SUBC 41h/7 -> C=1). */
            if (d >= 0) s->st0 |= ST0_C; else s->st0 &= ~ST0_C;
            if (dst) s->b = sext40(r); else s->a = sext40(r);
            return consumed + s->lk_used;
        }
        default:
            v = (s->st1 & ST1_SXM) ? (int16_t)val : (uint16_t)val;
            break;
        }
        if (dst) s->b = sext40(v); else s->a = sext40(v);
        /* CALAD-zone LD trace: every LD/LDU/LDR that targets A while executing in DARAM near the
         * CALAD cluster. */
        return consumed + s->lk_used;
    }

    case 0x0: {
        addr = resolve_smem(s, op, &ind);
        int dst = (op >> 8) & 1;
        int sub = (op >> 9) & 0x07;
        uint16_t val = data_read(s, addr);
        int64_t v;
        bool is_sub = (sub & 0x4) != 0;
        bool is_unsigned = (sub == 1 || sub == 5);
        bool ts_shift = (sub == 2 || sub == 6);     /* ,TS variants */
        /* sub 3 = ADDC (0x0600) and sub 7 = SUBB (0x0E00) carry the carry; the generic ADD/SUB path
         * drops it. */
        bool with_carry = (sub == 3 || sub == 7);
        v = is_unsigned ? (uint16_t)val
                        : ((s->st1 & ST1_SXM) ? (int16_t)val : (uint16_t)val);
        if (ts_shift) {
            int8_t ts = (int8_t)((s->t & 0x3F) | ((s->t & 0x20) ? 0xC0 : 0));
            v = (ts >= 0) ? (v << ts) : (v >> -ts);
        }
        {
            /* SUBB subtracts the BORROW, the logical inverse of C (SPRU172C example: A=6, C=0, SUBB
             * 6 -> A=-1 ; B=..06, C=1, SUBB 6 -> B=..00). */
            int64_t c = with_carry ? ((s->st0 & ST0_C) ? 1 : 0) : 0;
            if (is_sub && with_carry) c = 1 - c;
            /* [retenue] SPRU172C ADD/ADDS/ADDC/SUB/SUBS/SUBB "Affects C": carry out of bit 39 (add)
             * / no borrow (sub), carry-in included. */
            {   int64_t acc0 = dst ? s->b : s->a;
                if (is_sub) c54x_carry_sub40(s, acc0, v + c);
                else        c54x_carry_add40(s, acc0, v + c); }
            if (is_sub) {
                if (dst) s->b = sext40(s->b - v - c);
                else     s->a = sext40(s->a - v - c);
            } else {
                if (dst) s->b = sext40(s->b + v + c);
                else     s->a = sext40(s->a + v + c);
            }
        }
        /* CALAD-zone ADD/SUB trace: same scope as LD-A-TRACE. */
        return consumed + s->lk_used;
    }

    case 0x3:
        {
            int _h = c54x_mac_bit_family(s, op, consumed);
            if (_h >= 0) return _h;
        }
        /* 3xxx: MAC / MAS, but SQURA and BITT first. */
        addr = resolve_smem(s, op, &ind);
        {
            uint16_t val = data_read(s, addr);
            /* SQURA Smem,src (0x3800/0xFE00, bit 8 = src): src = src + Smem*Smem. */
            /* ADD Smem, 16, src [, dst] : dst = src + (Smem << 16). */
            if ((op & 0xFC00) == 0x3C00) {
                int64_t srcv = ((op >> 9) & 1) ? s->b : s->a;
                int64_t r = sext40(srcv + c54x_smem16_shifted(s, val));
                if ((op >> 8) & 1) s->b = r; else s->a = r;
                return consumed + s->lk_used;
            }
            if ((op & 0xFF00) == 0x3400) {
                int bitt_idx = 15 - (s->t & 0xF);
                if ((val >> bitt_idx) & 1) s->st0 |= ST0_TC;
                else                       s->st0 &= ~ST0_TC;
                return consumed + s->lk_used;
            }

            if ((op & 0xFE00) == 0x3800) {
                int64_t sq = (int64_t)(int16_t)val * (int64_t)(int16_t)val;
                if (s->st1 & ST1_FRCT) sq <<= 1;
                int sdst = (op >> 8) & 1;
                if (sdst) s->b = sext40(s->b + sq);
                else      s->a = sext40(s->a + sq);
                /* SPRU172C: "SQURA Smem, src : src = src + Smem * Smem, T = Smem". */
                s->t = val;
                return consumed + s->lk_used;
            }
            /* Correct SQURS = DEFAULT. */
            if ((op & 0xFE00) == 0x3A00) {
                int64_t sq = (int64_t)(int16_t)val * (int64_t)(int16_t)val;
                if (s->st1 & ST1_FRCT) sq <<= 1;
                if ((op >> 8) & 1) s->b = sext40(s->b - sq);
                else               s->a = sext40(s->a - sq);
                s->t = val;
                return consumed + s->lk_used;
            }
            if ((op & 0xFF00) == 0x3600) {
                int64_t ahi = (sext40(s->a) >> 16) & 0x1FFFF;          /* A(32-16), 17-bit operand */
                if (ahi & 0x10000) ahi -= 0x20000;
                int64_t prod = ahi * (int64_t)(int16_t)s->t;
                if (s->st1 & ST1_FRCT) prod <<= 1;
                int64_t old_b = s->b;
                s->a = sext40(((prod + old_b) + 0x8000) & ~0xFFFFLL);
                s->b = sext40(c54x_smem16_shifted(s, val));
                return consumed + s->lk_used;
            }
            int dst = (op >> 8) & 1;
            int64_t product = (int64_t)(int16_t)s->t * (int64_t)(int16_t)val;
            if (s->st1 & ST1_FRCT) product <<= 1;
            if (dst) s->b = sext40(s->b + product);
            else     s->a = sext40(s->a + product);
        }
        return consumed + s->lk_used;

    case 0x2:
        {
            int _h = c54x_mac_bit_family(s, op, consumed);
            if (_h >= 0) return _h;
        }
        /* 2xxx: MPY, SQUR, MAS, MAC variants */
        {
            int sub = (op >> 8) & 0xF;
            addr = resolve_smem(s, op, &ind);
            uint16_t val = data_read(s, addr);
            int64_t product;
            int dst;
            switch (sub) {
            case 0x0: case 0x1: /* MPY Smem, A/B */
                product = (int64_t)(int16_t)s->t * (int64_t)(int16_t)val;
                if (s->st1 & ST1_FRCT) product <<= 1;
                if (sub & 1) s->b = sext40(product);
                else         s->a = sext40(product);
                return consumed + s->lk_used;
            /* binutils: mpyr 0x2200/0xFE00, mpyu 0x2400/0xFE00, squr 0x2600/0xFE00, so `sub = (op
             * >> 8) & 0xF` is 2/3 for MPYR, 4/5 for MPYU and 6/7 for SQUR. */
            case 0x2: case 0x3: /* MPYR Smem, dst : dst = rnd(T * Smem) */
                product = (int64_t)(int16_t)s->t * (int64_t)(int16_t)val;
                if (s->st1 & ST1_FRCT) product <<= 1;
                product = (product + 0x8000) & ~0xFFFFLL;
                if (sub & 1) s->b = sext40(product);
                else         s->a = sext40(product);
                return consumed + s->lk_used;
            case 0x4: case 0x5: /* MPYU Smem, dst : dst = uns(T) * uns(Smem) */
                product = (int64_t)(uint16_t)s->t * (int64_t)(uint16_t)val;
                if (s->st1 & ST1_FRCT) product <<= 1;
                if (sub & 1) s->b = sext40(product);
                else         s->a = sext40(product);
                return consumed + s->lk_used;
            case 0x6: case 0x7: /* SQUR Smem, dst : dst = Smem*Smem ; T = Smem */
                product = (int64_t)(int16_t)val * (int64_t)(int16_t)val;
                if (s->st1 & ST1_FRCT) product <<= 1;
                s->t = val;
                if (sub & 1) s->b = sext40(product);
                else         s->a = sext40(product);
                return consumed + s->lk_used;
            case 0x8: case 0x9: /* MPYA Smem (A = T * Smem, B += A) or variants */
                product = (int64_t)(int16_t)s->t * (int64_t)(int16_t)val;
                if (s->st1 & ST1_FRCT) product <<= 1;
                if (sub & 1) { s->a += s->b; s->b = sext40(product); }
                else         { s->b += s->a; s->a = sext40(product); }
                return consumed + s->lk_used;
            case 0xA: case 0xB: /* MACA[R] Smem, A/B (A += B * Smem then B = T * Smem) */
                dst = sub & 1;
                product = (int64_t)(int16_t)s->t * (int64_t)(int16_t)val;
                if (s->st1 & ST1_FRCT) product <<= 1;
                if (dst) { s->a = sext40(s->a + s->b); s->b = sext40(product); }
                else     { s->b = sext40(s->b + s->a); s->a = sext40(product); }
                s->t = val;
                return consumed + s->lk_used;
            default:
                /* MAS variants and others */
                product = (int64_t)(int16_t)s->t * (int64_t)(int16_t)val;
                if (s->st1 & ST1_FRCT) product <<= 1;
                dst = sub & 1;
                if (dst) s->b = sext40(s->b - product);
                else     s->a = sext40(s->a - product);
                return consumed + s->lk_used;
            }
        }

    case 0x4:
        {
            uint8_t op8 = hi8;            /* (op >> 8) & 0xFF */
            int dst_b = op8 & 0x01;        /* bit8 = src/dst select (A=0, B=1) */
            int64_t *acc_dst = dst_b ? &s->b : &s->a;

            if (op8 >= 0x40 && op8 <= 0x43) {
                /* SUB Smem, 16, src [, dst] : dst = src - (Smem << 16). */
                addr = resolve_smem(s, op, &ind);
                int64_t val = c54x_smem16_shifted(s, data_read(s, addr));
                int64_t srcv = ((op >> 9) & 1) ? s->b : s->a;
                *acc_dst = sext40(srcv - val);
                return consumed + s->lk_used;
            }
            if (op8 == 0x44 || op8 == 0x45) {
                /* LD Smem << 16, dst */
                addr = resolve_smem(s, op, &ind);
                int64_t val = c54x_smem16_shifted(s, data_read(s, addr));
                *acc_dst = sext40(val);
                return consumed + s->lk_used;
            }
            if (op8 == 0x46) {
                /* LD Smem, DP — load DP from low 9 bits of Smem */
                addr = resolve_smem(s, op, &ind);
                uint16_t val = data_read(s, addr);
                s->st0 = (s->st0 & ~ST0_DP_MASK) | (val & ST0_DP_MASK);
                return consumed + s->lk_used;
            }
            if (op8 == 0x47) {
                /* RPT Smem loads the SINGLE repeat counter (RC), not the block counter (BRC). */
                addr = resolve_smem(s, op, &ind);
                uint16_t val = data_read(s, addr);
                s->rpt_count = val;
                s->rpt_active = true; s->rpt_fresh = true;
                /* + lk_used: with an absolute Smem (47f8 = RPT *(lk)) the instruction is TWO words. */
                s->pc += 1 + s->lk_used;
                return 0;
            }
            if (op8 == 0x48 || op8 == 0x49) {
                /* LDM MMR, dst — load accumulator from a memory-mapped reg */
                int mmr = op & 0x7F;
                uint16_t val = data_read(s, mmr);
                /* SPRU172C LDM : (MMR) -> dst(15-0), 0 -> dst(39-16) : zero-extended, whatever SXM
                 * says. */
                *acc_dst =(int64_t)(uint16_t)val;
                return consumed + s->lk_used;
            }
            if (op8 == 0x4A) {
                /* PSHM MMR — push memory-mapped reg onto stack */
                int mmr = op & 0x7F;
                uint16_t val = data_read(s, mmr);
                s->sp = (s->sp - 1) & 0xFFFF;
                data_write(s, s->sp, val);
                return consumed + s->lk_used;
            }
            if (op8 == 0x4B) {
                /* PSHD Smem — push data memory onto stack */
                addr = resolve_smem(s, op, &ind);
                uint16_t val = data_read(s, addr);
                s->sp = (s->sp - 1) & 0xFFFF;
                data_write(s, s->sp, val);
                return consumed + s->lk_used;
            }
            if (op8 == 0x4C) {
                /* LTD Smem — T = mem[Smem]; mem[Smem+1] = mem[Smem] */
                addr = resolve_smem(s, op, &ind);
                uint16_t val = data_read(s, addr);
                s->t = val;
                data_write(s, (addr + 1) & 0xFFFF, val);
                return consumed + s->lk_used;
            }
            if (op8 == 0x4D) {
                /* DELAY Smem — mem[Smem+1] = mem[Smem] (delay-line shift) */
                addr = resolve_smem(s, op, &ind);
                uint16_t val = data_read(s, addr);
                data_write(s, (addr + 1) & 0xFFFF, val);
                return consumed + s->lk_used;
            }
            if (op8 == 0x4E || op8 == 0x4F) {
                /* DST src, Lmem — store accumulator to long memory. */
                addr = resolve_smem(s, op, &ind) & 0xFFFE;
                int64_t v = st_sat(s, *acc_dst);
                data_write(s, addr,         (uint16_t)((v >> 16) & 0xFFFF));
                data_write(s, (addr+1)&0xFFFF, (uint16_t)(v & 0xFFFF));
                return consumed + s->lk_used;
            }
        }
        return consumed + s->lk_used;

    case 0x5:
        /* 5xxx: shifts — SFTA, SFTL and the dual long-word family. */
        {
            /* Dual long-word DADST/DSADT Lmem,dst (1 word). */
            uint8_t dl_hi = (op >> 8) & 0xFF;
            if (dl_hi >= 0x50 && dl_hi <= 0x5F) {
                uint16_t laddr  = resolve_lmem(s, op);
                uint16_t lhi    = data_read(s, laddr);
                /* Lmem: high word AT the address, low word at address ^ 1 (SPRU172C DADD example,
                 * AR3 = 0101h: hi = data[0101h], lo = data[0100h]). */
                uint16_t llo    = data_read(s, (uint16_t)(laddr ^ 1));
                int      c16    = (s->st1 & ST1_C16) != 0;
                int      sxm    = (s->st1 & ST1_SXM) != 0;
                int16_t  lhi16  = (int16_t)lhi, llo16 = (int16_t)llo;
                uint32_t lmem32 = ((uint32_t)lhi << 16) | llo;
                int64_t  lmem40 = sxm ? (int64_t)(int32_t)lmem32 : (int64_t)(uint32_t)lmem32;
                /* [retenue] SPRU172C: the whole family except DLD "Affects C". */
#define DL_C16_ADD(x, y) do { if ((((uint32_t)(uint16_t)(x) + (uint16_t)(y)) >> 16) & 1) \
                                   s->st0 |= ST0_C; else s->st0 &= ~ST0_C; } while (0)
#define DL_C16_SUB(x, y) do { if ((uint16_t)(x) >= (uint16_t)(y)) \
                                   s->st0 |= ST0_C; else s->st0 &= ~ST0_C; } while (0)
                if (dl_hi <= 0x53) {                 /* DADD Lmem,src[,dst] : dst = src + Lmem */
                    int64_t *src = ((op >> 9) & 1) ? &s->b : &s->a;
                    int64_t *dst = ((op >> 8) & 1) ? &s->b : &s->a;
                    if (!c16) c54x_carry_add40(s, *src, lmem40);
                    else      DL_C16_ADD(*src >> 16, lhi);
                    if (!c16) *dst = sext40(*src + lmem40);
                    else { int32_t hi = (int32_t)(int16_t)((*src >> 16) & 0xFFFF) + lhi16;
                           int32_t lo = (int32_t)(int16_t)(*src & 0xFFFF) + llo16;
                           *dst = sext40(((int64_t)hi << 16) | ((uint32_t)lo & 0xFFFF)); }
                } else if (dl_hi <= 0x55) {          /* DSUB Lmem,src : src = src - Lmem */
                    int64_t *src = ((op >> 8) & 1) ? &s->b : &s->a;
                    if (!c16) c54x_carry_sub40(s, *src, lmem40);
                    else      DL_C16_SUB(*src >> 16, lhi);
                    if (!c16) *src = sext40(*src - lmem40);
                    else { int32_t hi = (int32_t)(int16_t)((*src >> 16) & 0xFFFF) - lhi16;
                           int32_t lo = (int32_t)(int16_t)(*src & 0xFFFF) - llo16;
                           *src = sext40(((int64_t)hi << 16) | ((uint32_t)lo & 0xFFFF)); }
                } else if (dl_hi <= 0x57) {          /* DLD Lmem,dst : dst = Lmem */
                    int64_t *dst = ((op >> 8) & 1) ? &s->b : &s->a;
                    if (!c16) *dst = sext40(lmem40);
                    else *dst = sext40(((int64_t)lhi16 << 16) | (uint16_t)llo);
                } else if (dl_hi <= 0x59) {          /* DRSUB Lmem,src : src = Lmem - src */
                    int64_t *src = ((op >> 8) & 1) ? &s->b : &s->a;
                    if (!c16) c54x_carry_sub40(s, lmem40, *src);
                    else      DL_C16_SUB(lhi, *src >> 16);
                    if (!c16) *src = sext40(lmem40 - *src);
                    else { int32_t hi = lhi16 - (int32_t)(int16_t)((*src >> 16) & 0xFFFF);
                           int32_t lo = llo16 - (int32_t)(int16_t)(*src & 0xFFFF);
                           *src = sext40(((int64_t)hi << 16) | ((uint32_t)lo & 0xFFFF)); }
                } else {                              /* DADST/DSUBT/DSADT Lmem,dst : use T */
                    int64_t *dst = ((op >> 8) & 1) ? &s->b : &s->a;
                    int16_t t16 = (int16_t)s->t;
                    int64_t r;
                    if (c16) {
                        int sgn_hi = (dl_hi <= 0x5B) ? +1 : -1;   /* DADST hi+T; DSUBT/DSADT hi-T */
                        int sgn_lo = (dl_hi <= 0x5D) ? -1 : +1;   /* DADST/DSUBT lo-T; DSADT lo+T */
                        int32_t hi = (int32_t)lhi16 + sgn_hi * (int32_t)t16;
                        int32_t lo = (int32_t)llo16 + sgn_lo * (int32_t)t16;
                        r = ((int64_t)hi << 16) | ((uint32_t)lo & 0xFFFF);
                        if (sgn_hi > 0) DL_C16_ADD(lhi, t16); else DL_C16_SUB(lhi, t16);
                    } else {
                        uint32_t tt32 = ((uint32_t)(uint16_t)t16 << 16) | (uint16_t)t16;
                        int64_t tt40 = sxm ? (int64_t)(int32_t)tt32 : (int64_t)(uint32_t)tt32;
                        r = (dl_hi <= 0x5B) ? (lmem40 + tt40) : (lmem40 - tt40); /* DADST adds, the others subtract */
                        if (dl_hi <= 0x5B) c54x_carry_add40(s, lmem40, tt40);
                        else               c54x_carry_sub40(s, lmem40, tt40);
                    }
                    *dst = sext40(r);
                }
#undef DL_C16_ADD
#undef DL_C16_SUB
                return consumed + s->lk_used;
            }
            int dst = (op >> 8) & 1;
            int64_t *acc = dst ? &s->b : &s->a;
            int sub = (op >> 9) & 0x7;
            if (sub <= 1) {
                /* 50xx/51xx: SFTA src, ASM shift */
                int shift = asm_shift(s);
                if (shift >= 0) *acc = sext40(*acc << shift);
                else            *acc = sext40(*acc >> (-shift));
            } else if (sub == 2 || sub == 3) {
                /* 54xx/55xx: SFTA src, #shift (immediate in Smem) */
                addr = resolve_smem(s, op, &ind);
                int shift = (int16_t)data_read(s, addr);
                if (shift >= 0) *acc = sext40(*acc << shift);
                else            *acc = sext40(*acc >> (-shift));
            } else if (sub == 4 || sub == 5) {
                /* 58xx/59xx: SFTL src, ASM shift (logical) */
                int shift = asm_shift(s);
                uint64_t u = (uint64_t)(*acc) & 0xFFFFFFFFFFULL;
                if (shift >= 0) *acc = sext40((int64_t)(u << shift));
                else            *acc = sext40((int64_t)(u >> (-shift)));
            } else if (sub == 6 || sub == 7) {
                /* 5Cxx/5Dxx/5Exx/5Fxx: SFTL with Smem or other */
                addr = resolve_smem(s, op, &ind);
                int shift = (int16_t)data_read(s, addr);
                uint64_t u = (uint64_t)(*acc) & 0xFFFFFFFFFFULL;
                if (shift >= 0) *acc = sext40((int64_t)(u << shift));
                else            *acc = sext40((int64_t)(u >> (-shift)));
            }
        }
        return consumed + s->lk_used;

    case 0x8: case 0x9:
        /* 8xxx/9xxx: Memory moves, PORTR/PORTW */

        if ((op & 0xFC00) == 0x9000) {
            uint16_t xa = resolve_xmem(s, op);
            uint16_t xv = data_read(s, xa);
            int shft = op & 0xF;
            int64_t v = ((s->st1 & ST1_SXM) ? (int64_t)(int16_t)xv : (int64_t)xv) << shft;
            int64_t *srcp = (op & 0x0100) ? &s->b : &s->a;
            /* [retenue] SPRU172C: ADD/SUB Xmem,SHFT affect C. */
            if (op & 0x0200) c54x_carry_sub40(s, *srcp, v);
            else             c54x_carry_add40(s, *srcp, v);
            *srcp = sext40((op & 0x0200) ? (*srcp - v) : (*srcp + v));
            return consumed + s->lk_used;
        }

        /* 94xx: MVDK Smem, dmad — Move data(Smem) to data(dmad) (2 words) */
        if (hi8 == 0x94) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            data_write(s, op2, data_read(s, addr));
            return consumed + s->lk_used;
        }
        /* 95xx: MVKD dmad, Smem — Move data(dmad) to data(Smem) (2 words) */
        if (hi8 == 0x95) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            data_write(s, addr, data_read(s, op2));
            return consumed + s->lk_used;
        }
        /* 96xx: MVDP Smem, pmad — Move data to program (2 words) */
        if (hi8 == 0x96) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            s->prog[op2] = data_read(s, addr);
            return consumed + s->lk_used;
        }

        if (hi8 == 0x98 || hi8 == 0x99) {
            /* STL src, SHFT, Xmem — store LOW (acc & 0xFFFF). */
            addr = resolve_xmem(s, op);
            int src = hi8 & 1;
            int64_t acc = st_sat(s, src ? s->b : s->a);
            data_write(s, addr, (uint16_t)(acc & 0xFFFF));
            return consumed + s->lk_used;
        }
        if (hi8 == 0x9A || hi8 == 0x9B) {
            /* STH src, SHFT, Xmem — store HIGH (acc >> 16). */
            addr = resolve_xmem(s, op);
            int src = hi8 & 1;
            int64_t acc = st_sat(s, src ? s->b : s->a);
            data_write(s, addr, (uint16_t)((acc >> 16) & 0xFFFF));
            return consumed + s->lk_used;
        }

        /* 0x9C-0x9F range: SACCD/SRCCD/STRCD — conditional stores */

        if ((op & 0xFC00) == 0x9C00) {
            uint16_t xaddr = resolve_xmem(s, op);
            int cond = op & 0x0F;
            int64_t ca = sext40((cond & 0x8) ? s->b : s->a);
            int take;
            switch (cond & 0x7) {
            case 0x5: take = (ca == 0); break;
            case 0x4: take = (ca != 0); break;
            case 0x6: take = (ca > 0);  break;
            case 0x2: take = (ca >= 0); break;
            case 0x3: take = (ca < 0);  break;
            case 0x7: take = (ca <= 0); break;
            default:  take = 0; break;
            }
            uint16_t val;
            if (!take)                        val = data_read(s, xaddr);
            else if (hi8 == 0x9C)             val = s->t;
            else if (hi8 == 0x9D)             val = s->brc;
            else {
                int64_t src = (op & 0x0100) ? s->b : s->a;
                int ash = asm_shift(s);
                int64_t sh = (ash >= 0) ? (src << ash) : (src >> (-ash));
                val = (uint16_t)((sh >> 16) & 0xFFFF);
            }
            data_write(s, xaddr, val);
            return consumed + s->lk_used;
        }
        /* POPM MMR — pop top-of-stack into MMR (1-word). */
        if ((op & 0xFF00) == 0x8A00) {
            uint16_t mmr = op & 0x7F;
            uint16_t val = data_read(s, s->sp);
            s->sp = (s->sp + 1) & 0xFFFF;
            data_write(s, mmr, val);
            return consumed + s->lk_used;
        }
        /* 0x88xx-0x89xx: STLM src, MMR (1-word!) Per tic54x-opc.c: { "stlm", 1,2,2, 0x8800, 0xFE00,
         * ... */
        if (hi8 == 0x88 || hi8 == 0x89) {
            int src = (op >> 8) & 1;  /* 0 = A, 1 = B */
            int mmr = resolve_mmr(s, op);   /* direct or *ARx / *ARx- / *ARx+ */
            uint16_t val = (uint16_t)(st_sat(s, src ? s->b : s->a) & 0xFFFF);
            data_write(s, (uint16_t)mmr, val);  /* MMRs alias addr 0x00..0x1F */
            return consumed + s->lk_used;
        }
        /* 0x8Bxx: POPD Smem — pop top-of-stack into data memory, the mirror of PSHD (0x4B):
         * PSHM/POPM are 0x4A/0x8A, PSHD/POPD are 0x4B/0x8B. */
        if (hi8 == 0x8B) {
            addr = resolve_smem(s, op, &ind);
            uint16_t val = data_read(s, s->sp);
            s->sp = (s->sp + 1) & 0xFFFF;
            data_write(s, addr, val);
            return consumed + s->lk_used;
        }
        if (hi8 == 0x80) {
            addr = resolve_smem(s, op, &ind);
            data_write(s, addr, (uint16_t)(st_sat(s, s->a) & 0xFFFF));
            return consumed + s->lk_used;
        }
        if (hi8 == 0x8C) {
            addr = resolve_smem(s, op, &ind);
            data_write(s, addr, s->t);
            return consumed + s->lk_used;
        }
        /* 0x8E/0x8F : CMPS src, Smem — Compare, Select & Store Maximum (SPRU172C p.4-35). */
        if (hi8 == 0x8E || hi8 == 0x8F) {
            addr = resolve_smem(s, op, &ind);
            int src = (op >> 8) & 1;
            int64_t acc = src ? s->b : s->a;
            int16_t hi = (int16_t)((acc >> 16) & 0xFFFF);
            int16_t lo = (int16_t)(acc & 0xFFFF);
            s->trn = (uint16_t)(s->trn << 1);
            if (hi > lo) {
                data_write(s, addr, (uint16_t)hi);
                s->trn &= ~0x0001u;
                s->st0 &= ~ST0_TC;
            } else {
                data_write(s, addr, (uint16_t)lo);
                s->trn |= 0x0001u;
                s->st0 |= ST0_TC;
            }
            return consumed + s->lk_used;
        }
        if (hi8 == 0x9F) {
            /* PORTW Smem, PA — write I/O port */
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            /* Log I/O port writes */
            data_read(s, addr);
            return consumed + s->lk_used;
        }
        /* 85xx: MVPD pmad, Smem (prog→data, different encoding) */
        if (hi8 == 0x85) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            data_write(s, addr, prog_read(s, op2));
            return consumed + s->lk_used;
        }
        /* 0x86/0x87: STH src,ASM,Smem — store the HIGH half (acc >> 16) shifted by ASM into Smem,
         * ONE word, bit 8 = src (0=A, 1=B), mask 0xFE00. */
        if (hi8 == 0x86 || hi8 == 0x87) {
            addr = resolve_smem(s, op, &ind);
            int shift = asm_shift(s);
            int src = hi8 & 1;            /* 0x86→A, 0x87→B */
            int64_t v = src ? s->b : s->a;
            if (shift >= 0) v <<= shift; else v >>= (-shift);
            v = st_sat(s, v);
            data_write(s, addr, (uint16_t)((v >> 16) & 0xFFFF));  /* STH = high word */
            return consumed + s->lk_used;
        }

        /* 0x81xx: STL B, Smem (src=B, no shift) */
        if (hi8 == 0x81) {
            addr = resolve_smem(s, op, &ind);
            data_write(s, addr, (uint16_t)(st_sat(s, s->b) & 0xFFFF));
            return consumed + s->lk_used;
        }
        /* 0x82xx: STH A, Smem (src=A, no shift) */
        if (hi8 == 0x82) {
            addr = resolve_smem(s, op, &ind);
            data_write(s, addr, (uint16_t)((st_sat(s, s->a) >> 16) & 0xFFFF));
            return consumed + s->lk_used;
        }
        /* 89xx: ST src, Smem with shift or MVDK variants */
        if (hi8 == 0x89) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            data_write(s, op2, data_read(s, addr));
            return consumed + s->lk_used;
        }
        /* 0x8B is POPD Smem, handled above; this is unreachable and stays a 1-word no-op. */
        if (hi8 == 0x8B) {
            return 1;
        }
        /* 8Dxx: MVDD Smem, Smem */
        if (hi8 == 0x8D) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            data_write(s, op2, data_read(s, addr));
            return consumed + s->lk_used;
        }
        /* 0x83xx: STH B, Smem (src=B, no shift) */
        if (hi8 == 0x83) {
            addr = resolve_smem(s, op, &ind);
            data_write(s, addr, (uint16_t)((st_sat(s, s->b) >> 16) & 0xFFFF));
            return consumed + s->lk_used;
        }
        /* 0x84xx: STL A, ASM, Smem (src=A, with ASM shift). */
        if (hi8 == 0x84) {
            addr = resolve_smem(s, op, &ind);
            int shift = asm_shift(s);
            int64_t v = s->a;
            if (shift >= 0) v <<= shift; else v >>= (-shift);
            v = st_sat(s, v);
            data_write(s, addr, (uint16_t)(v & 0xFFFF));
            return consumed + s->lk_used;
        }
        /* 91xx: MVKD dmad, Smem (another encoding) */
        if (hi8 == 0x91) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            data_write(s, addr, data_read(s, op2));
            return consumed + s->lk_used;
        }
        /* 97xx: ST #lk, Smem (2-word). */
        if (hi8 == 0x97) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            data_write(s, addr, op2);
            return consumed + s->lk_used;
        }
        goto unimpl;

    case 0xA: case 0xB:
        /* Axx/Bxx: STLM, LDMM, misc accumulator ops */

        if (hi8 == 0xA4 || hi8 == 0xA5 || hi8 == 0xA6 || hi8 == 0xA7 ||
            hi8 == 0xB4 || hi8 == 0xB5 || hi8 == 0xB6 || hi8 == 0xB7 ||
            hi8 == 0xB0 || hi8 == 0xB1 || hi8 == 0xB2 || hi8 == 0xB3) {
            int xar_d  = ((op >> 4) & 0x03) + 2;
            int yar_d  = (op & 0x03) + 2;
            int xmod_d = (op >> 6) & 0x03;
            int ymod_d = (op >> 2) & 0x03;
            uint16_t xval_d = data_read(s, s->ar[xar_d]);
            uint16_t yval_d = data_read(s, s->ar[yar_d]);
            /* Post-modify (SPRU131G Table 5-8) */
            switch (xmod_d) {
            case 1: s->ar[xar_d]--; break;
            case 2: s->ar[xar_d]++; break;
            case 3: s->ar[xar_d] = c54x_circ_ref(s->ar[xar_d], +(int16_t)s->ar[0], s->bk); break;
            }
            switch (ymod_d) {
            case 1: s->ar[yar_d]--; break;
            case 2: s->ar[yar_d]++; break;
            case 3: s->ar[yar_d] = c54x_circ_ref(s->ar[yar_d], +(int16_t)s->ar[0], s->bk); break;
            }
            /* The dual family multiplies its TWO MEMORY operands together, not T by Xmem. */
            {
                int is_mpy   = (hi8 == 0xA4 || hi8 == 0xA5);
                int is_macsu = (hi8 == 0xA6 || hi8 == 0xA7);
                int is_macr  = (hi8 >= 0xB4 && hi8 <= 0xB7);
                int64_t p = is_macsu
                    ? (int64_t)(uint16_t)xval_d * (int64_t)(int16_t)yval_d
                    : (int64_t)(int16_t)xval_d * (int64_t)(int16_t)yval_d;
                if (s->st1 & ST1_FRCT) p <<= 1;
                /* SPRU172C MACR Xmem,Ymem : dst = rnd(src + X*Y), the RESULT is rounded (as for
                 * MACR Smem). */
                if (is_macr && c54x_mac_ancien()) p = (p + 0x8000) & ~0xFFFFLL;   /* rnd() clears bits 15-0 */
                if (is_macr && !c54x_mac_ancien()) p += 0x8000;
                int dstb, srcb;
                if (is_mpy || is_macsu) {          /* mask 0xFE00: bit 8 = acc */
                    dstb = hi8 & 1; srcb = dstb;
                } else {                            /* mask 0xFC00: b9 = src, b8 = dst */
                    srcb = (op >> 9) & 1; dstb = (op >> 8) & 1;
                }
                int64_t base = srcb ? s->b : s->a;
                int64_t res  = is_mpy ? p : (base + p);
                if (is_macr) res &= ~(int64_t)0xFFFF;   /* rnd(): +0x8000 then clear the low half */
                if (dstb) s->b = sext40(res);
                else      s->a = sext40(res);
                s->t = xval_d;                      /* C54x side effect: T <- Xmem */
                return consumed + s->lk_used;
            }
        }

        /* 0xA1xx is NOT SQDST. */

        if (hi8 == 0xBC || hi8 == 0xBD || hi8 == 0xBE || hi8 == 0xBF) {
            /* 2-bit Xmem/Ymem decoding per SPRU131G tables 5-6/5-8. */
            int xar_p  = ((op >> 4) & 0x03) + 2;
            int yar_p  = (op & 0x03) + 2;
            int xmod_p = (op >> 6) & 0x03;
            int ymod_p = (op >> 2) & 0x03;
            uint16_t xval_p = data_read(s, s->ar[xar_p]);
            uint16_t yval_p = data_read(s, s->ar[yar_p]);
            switch (xmod_p) { case 1: s->ar[xar_p]--; break; case 2: s->ar[xar_p]++; break;
                case 3: s->ar[xar_p] = c54x_circ_ref(s->ar[xar_p], +(int16_t)s->ar[0], s->bk); break; }
            switch (ymod_p) { case 1: s->ar[yar_p]--; break; case 2: s->ar[yar_p]++; break;
                case 3: s->ar[yar_p] = c54x_circ_ref(s->ar[yar_p], +(int16_t)s->ar[0], s->bk); break; }
            /* 0xBC00-0xBFFF is dual MASR, not POLY. */
            {
                int64_t pr = (int64_t)(int16_t)xval_p * (int64_t)(int16_t)yval_p;
                if (s->st1 & ST1_FRCT) pr <<= 1;
                int srcr = (op >> 9) & 1, dstr = (op >> 8) & 1;
                int64_t baser = srcr ? s->b : s->a;
                int64_t resr;
                if (c54x_mac_ancien()) {
                    pr = (pr + 0x8000) & ~0xFFFFLL;     /* round: bits 15-0 cleared */
                    resr = baser - pr;
                } else {
                    resr = (baser - pr + 0x8000) & ~0xFFFFLL;
                }
                if (dstr) s->b = sext40(resr);
                else      s->a = sext40(resr);
                s->t = xval_p;
                return consumed + s->lk_used;
            }
        }

        /* B8-BB: MAS/MASR Xmem, Ymem (subtract variants) or POLY-like */
        if (hi8 == 0xB8 || hi8 == 0xB9 || hi8 == 0xBA || hi8 == 0xBB) {
            /* 0xBA is LDMM, handled below. */
            if (hi8 == 0xBA) goto ba_handler;
            /* 2-bit Xmem/Ymem decoding per SPRU131G tables 5-6/5-8. */
            int xar_b8  = ((op >> 4) & 0x03) + 2;
            int yar_b8  = (op & 0x03) + 2;
            int xmod_b8 = (op >> 6) & 0x03;
            int ymod_b8 = (op >> 2) & 0x03;
            uint16_t xval_b8 = data_read(s, s->ar[xar_b8]);
            uint16_t yval_b8 = data_read(s, s->ar[yar_b8]);
            switch (xmod_b8) { case 1: s->ar[xar_b8]--; break; case 2: s->ar[xar_b8]++; break;
                case 3: s->ar[xar_b8] = c54x_circ_ref(s->ar[xar_b8], +(int16_t)s->ar[0], s->bk); break; }
            switch (ymod_b8) { case 1: s->ar[yar_b8]--; break; case 2: s->ar[yar_b8]++; break;
                case 3: s->ar[yar_b8] = c54x_circ_ref(s->ar[yar_b8], +(int16_t)s->ar[0], s->bk); break; }
            int64_t prod_b8 = (int64_t)(int16_t)xval_b8 * (int64_t)(int16_t)yval_b8;
            if (s->st1 & ST1_FRCT) prod_b8 <<= 1;
            int src_b8 = (op >> 9) & 1;
            int dst_b8 = (op >> 8) & 1;
            int64_t base_b8 = src_b8 ? s->b : s->a;
            if (dst_b8) s->b = sext40(base_b8 - prod_b8);
            else        s->a = sext40(base_b8 - prod_b8);
            s->t = xval_b8;
            return consumed + s->lk_used;
        }
ba_handler:
        if (hi8 == 0xBA) {
            /* LDMM MMR, dst — load the MMR value into the accumulator. */
            uint16_t mmr = op & 0x7F;
            int dst = (op >> 4) & 1;
            int64_t v = (int64_t)(int16_t)data_read(s, mmr);
            if (dst) s->b = sext40(v);
            else     s->a = sext40(v);
            return consumed + s->lk_used;
        }
        /* Parallel LD||MAC family: 0xA800-0xAFFF, ONE word. */
        if ((op & 0xF800) == 0xA800) {
            int xar_l  = ((op >> 4) & 0x03) + 2;
            int yar_l  = ( op       & 0x03) + 2;
            int xmod_l = (op >> 6) & 0x03;
            int ymod_l = (op >> 2) & 0x03;
            uint16_t xv_l = data_read(s, s->ar[xar_l]);
            uint16_t yv_l = data_read(s, s->ar[yar_l]);
            int dst_l  = (op >> 8) & 1;              /* accumulator of the LD */
            int soust  = ((op >> 10) & 1);           /* 0xAC/0xAE = subtract */
            int arrondi= ((op >> 9)  & 1);           /* 0xAA/0xAE = round */
            int64_t p_l = (int64_t)(int16_t)s->t * (int64_t)(int16_t)yv_l;
            if (s->st1 & ST1_FRCT) p_l <<= 1;
            int ld_rnd_ancien = c54x_mac_ancien();
            if (arrondi && ld_rnd_ancien) p_l = (p_l + 0x8000) & ~0xFFFFLL;   /* rnd() clears bits 15-0 */
            int64_t *acc_ld = dst_l ? &s->b : &s->a;   /* receives the LD */
            int64_t *acc_op = dst_l ? &s->a : &s->b;   /* receives the MAC */
            int64_t r_l = soust ? (*acc_op - p_l) : (*acc_op + p_l);
            if (arrondi && !ld_rnd_ancien) r_l = (r_l + 0x8000) & ~0xFFFFLL;
            *acc_op = sext40(r_l);
            *acc_ld = sext40((int64_t)(int16_t)xv_l << 16);
            c54x_par_postmod(s, xar_l, xmod_l);
            c54x_par_postmod(s, yar_l, ymod_l);
            return consumed + s->lk_used;            /* one word, T unchanged */
        }
        if (hi8 == 0xA8 || hi8 == 0xA9) {
            /* A8xx/A9xx: AND #lk, src[, dst] (2-word) */
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            int dst = op & 1;
            int64_t *acc = dst ? &s->b : &s->a;
            *acc = sext40(*acc & ((int64_t)op2 << 16));
            return consumed + s->lk_used;
        }
        /* 0xA000-0xA1FF is one instruction. */
        if ((op & 0xFE00) == 0xA000) {
            int xmod = (op >> 6) & 0x03;
            int xar  = ((op >> 4) & 0x03) + 2;
            int ymod = (op >> 2) & 0x03;
            int yar  = ( op       & 0x03) + 2;
            int64_t *dst = ((op >> 8) & 1) ? &s->b : &s->a;
            int16_t xv = (int16_t)data_read(s, s->ar[xar]);
            int16_t yv = (int16_t)data_read(s, s->ar[yar]);
            *dst = sext40(((int64_t)xv + (int64_t)yv) << 16);
            c54x_par_postmod(s, xar, xmod);
            c54x_par_postmod(s, yar, ymod);
            return consumed + s->lk_used;
        }
        if (hi8 == 0xA5) {
            /* CMPS src, Smem — compare and select (Viterbi) */
            addr = resolve_smem(s, op, &ind);
            uint16_t val = data_read(s, addr);
            int src = (op >> 4) & 1;
            int64_t acc = src ? s->b : s->a;
            int64_t cmp = (int64_t)(int16_t)val << 16;
            /* TRN shift left, TC set based on comparison */
            s->trn <<= 1;
            if (acc >= cmp) {
                s->st0 |= ST0_TC;
                s->trn |= 1;
            } else {
                s->st0 &= ~ST0_TC;
                if (src) s->b = cmp; else s->a = cmp;
            }
            return consumed + s->lk_used;
        }
        if (hi8 == 0xAE || hi8 == 0xAF) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            uint16_t sval = data_read(s, addr);
            int64_t prod = (int64_t)(int16_t)s->t * (int64_t)(int16_t)sval;
            if (s->st1 & ST1_FRCT) prod <<= 1;
            int dst = (hi8 & 0x01);
            if (dst) s->b = sext40(s->b + prod);
            else     s->a = sext40(s->a + prod);
            /* Data move: read from prog[pmad], write to data[addr] */
            uint16_t psrc = s->rpt_active ? s->mvpd_src : op2;
            data_write(s, addr, prog_fetch(s, psrc));
            s->mvpd_src = psrc + 1;
            s->t = sval;
            return consumed + s->lk_used;
        }
        /* ACxx/ADxx: MACP Smem, pmad, dst — MAC + program fetch (2 words) */
        if (hi8 == 0xAC || hi8 == 0xAD) {
            addr = resolve_smem(s, op, &ind);
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            uint16_t sval = data_read(s, addr);
            int64_t prod = (int64_t)(int16_t)s->t * (int64_t)(int16_t)sval;
            if (s->st1 & ST1_FRCT) prod <<= 1;
            int dst = (hi8 & 0x01);
            if (dst) s->b = sext40(s->b + prod);
            else     s->a = sext40(s->a + prod);
            /* Coeff fetch from program memory */
            uint16_t psrc = s->rpt_active ? s->mvpd_src : op2;
            s->t = prog_fetch(s, psrc);
            s->mvpd_src = psrc + 1;
            return consumed + s->lk_used;
        }
        /* ADD #lk, src[, dst] */
        if (hi8 == 0xA2) {
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            int dst = op & 1;
            int64_t v = (s->st1 & ST1_SXM) ? (int16_t)op2 : op2;
            if (dst) s->b = sext40(s->b + (v << 16));
            else     s->a = sext40(s->a + (v << 16));
            return consumed + s->lk_used;
        }
        /* SUB #lk */
        if (hi8 == 0xA3) {
            op2 = prog_fetch(s, s->pc + 1);
            consumed = 2;
            int dst = op & 1;
            int64_t v = (s->st1 & ST1_SXM) ? (int16_t)op2 : op2;
            if (dst) s->b = sext40(s->b - (v << 16));
            else     s->a = sext40(s->a - (v << 16));
            return consumed + s->lk_used;
        }
        goto unimpl;

    case 0xC: case 0xD:
        /* Parallel family: ST src,Ymem || <op> Xmem,dst (ONE word, SPRU172C 4-177..4-185). */
        {
            int s_acc = (op >> 9) & 1;        /* S = b9: source acc of the ST */
            int d_acc = (op >> 8) & 1;        /* D = b8: destination of the op */
            int xmod  = (op >> 6) & 3;
            int xar   = ((op >> 4) & 3) + 2;  /* Xmem : AR2..AR5 */
            int ymod  = (op >> 2) & 3;
            int yar   = ( op       & 3) + 2;  /* Ymem : AR2..AR5 */
            uint16_t xaddr = s->ar[xar];
            uint16_t yaddr = s->ar[yar];
            uint16_t xval  = data_read(s, xaddr);   /* read BEFORE the store */
            int64_t  sv    = s_acc ? s->b : s->a;
            int64_t *dstp  = d_acc ? &s->b : &s->a;
            int      ash   = asm_shift(s);
            int64_t  sh    = st_sat(s, (ash >= 0) ? (sv << ash) : (sv >> (-ash)));
            int64_t  xs    = (int64_t)(int16_t)xval;
            int64_t  prod;

            /* ST src,Ymem : Ymem = (src << ASM) >> 16 */
            data_write(s, yaddr, (uint16_t)((sh >> 16) & 0xFFFF));

            switch ((op >> 10) & 7) {         /* bits 12:10 = sub-class */
            case 0: { /* C0-C3 : || ADD Xmem,dst */
                int64_t other = d_acc ? s->a : s->b;
                *dstp = sext40(other + (xs << 16));
                break; }
            case 1: { /* C4-C7 : || SUB Xmem,dst -> Xmem<<16 - dst_ */
                int64_t other = d_acc ? s->a : s->b;
                *dstp = sext40((xs << 16) - other);
                break; }
            case 2:  /* C8-CB : || LD Xmem,dst */
                *dstp = sext40(xs << 16);
                break;
            case 3:  /* CC-CF : || MPY Xmem,dst */
                prod = (int64_t)(int16_t)s->t * xs;
                if (s->st1 & ST1_FRCT) prod <<= 1;
                *dstp = sext40(prod);
                break;
            default: /* D0-D7 MAC[R] (b11=0) , D8-DF MAS[R] (b11=1) */
                prod = (int64_t)(int16_t)s->t * xs;
                if (s->st1 & ST1_FRCT) prod <<= 1;
                if (op & 0x0400) {            /* R = b10: round */
                    prod += 0x8000;
                    prod &= ~0xFFFFLL;
                }
                *dstp = sext40((op & 0x0800) ? (*dstp - prod)
                                             : (*dstp + prod));
                break;
            }
            /* T is NOT modified by this family. */
            c54x_par_postmod(s, xar, xmod);
            c54x_par_postmod(s, yar, ymod);
            return consumed + s->lk_used;
        }

    default:
        break;
    }

unimpl:
    s->unimpl_count++;
    if (s->unimpl_count <= 200 || op != s->last_unimpl) {
        s->last_unimpl = op;
    }
    return consumed + s->lk_used;
}

extern int c54x_rapide;
extern int g_last_intr_vec;

static inline bool dsp_idle_fast_forward(C54xState *s, int *consumed_out)
{
    if (!((s->pc >= 0xe9ac && s->pc <= 0xe9b7) || (s->pc >= 0xcc62 && s->pc <= 0xcc6f)))
        return false;

    if (s->data[0x0800] | s->data[0x0802] | s->data[0x0804] | s->data[0x0807] |
        s->data[0x0814] | s->data[0x0816] | s->data[0x0818] | s->data[0x081B]) {
        return false;  /* something pending → exec normally */
    }
    /* Pending IRQ would also break us out of the dispatcher next iter. */
    if (!(s->st1 & ST1_INTM) && (s->ifr & s->imr)) {
        return false;
    }

    /* Fast-forward this dispatcher iteration. */
    *consumed_out = 8;
    return true;
}

/* sp_low watermark, coalesced per PC */

int c54x_run(C54xState *s, int n_insns)
{
    int executed = 0;

    /* Run counter, used by the BOOT trace further down. */

    while (executed < n_insns && s->running && !s->idle) {
        /* Top-of-loop SP chokepoint. */

        {
            int ff_cyc;
            if (dsp_idle_fast_forward(s, &ff_cyc)) {
                s->cycles    += ff_cyc;
                s->insn_count += ff_cyc;
                executed     += ff_cyc;
                continue;
            }
        }

        /* Replay any interrupt that fired while INTM=1. */
        if (!(s->st1 & ST1_INTM)) {
            uint16_t pending = s->ifr & s->imr;
            if (pending) {
                int imr_bit = __builtin_ctz(pending);
                int vec = imr_bit + 16;
                c54x_ifr_clear(s, (uint16_t)(1 << imr_bit), "vector-ex");
                s->sp--;
                data_write(s, s->sp, s->pc);
                /* A C54x interrupt is a far transition: save XPC unconditionally and force page 0
                 * for the vector fetch. */
                s->sp--;
                data_write(s, s->sp, s->xpc);
                s->st1 |= ST1_INTM;
                 g_last_intr_vec = vec;
                s->xpc = 0;
                uint16_t iptr = (s->pmst >> PMST_IPTR_SHIFT) & 0x1FF;
                s->pc = (iptr * 0x80) + vec * 4;
            }
        }

        /* Record PC in ring buffer */

        /* Track SP changes inside RPTB loops */
        ((c54x_rapide != 0)) ? 0 : prog_fetch(s, s->pc);

        /* Execute the instruction. */
        int consumed;
        uint16_t exec_pc = s->pc;
        /* OVLY-TRACE: the frame handler 0x013b..0x0160 (DARAM overlay) derails at the RET in 0x0157
         * with an empty stack. */
        if (exec_pc == 0xa4e4) {
            if (s->data[0x435b] == 0) {
                s->data[0x435b] =0x52ed;
            }
        }
        uint16_t exec_op = prog_fetch(s, s->pc);
        /* [trou-prog] a PC sliding through the empty program memory 0x2800..0x6fff (NOP) up to the
         * reset at 0x7000 -> DSP init, TCH state -1, DSP lost. */
        bool rpt_was_active = s->rpt_active;

        /* CALA-70C3 forensic probes. */

        {
            /* DISP-ENTRY: predecessor = the PC executed on the previous iteration. */
            static uint16_t s_last_run_op = 0;
            g_prev2_op = g_prev_op;     /* second to last (BC after cmpm/bitf ; st) */
            g_prev_op = s_last_run_op;
            /* Reliable TC: set by CMPM/BITF, kept across ANDM/ORM/XORM/ADDM #lk and ST/STM #k
             * (except STM to ST0), lost on any other instruction. */
            {
                uint16_t h = g_prev_op & 0xFF00;
                if ((g_prev_op & 0xFE00) == 0x6000) g_tc_fiable = 1;
                else if (!((h >= 0x6800 && h <= 0x6B00) || h == 0x7600 || (h == 0x7700 && (g_prev_op & 0xFF) != 0x06)))
                    g_tc_fiable = 0;
            }
            s_last_run_op = exec_op;
        }

        /* Silent capture of the LUT slot read at 0x834d (LD (DP<<7|0x07)<<1,A). */
        uint16_t ds_before = s->delay_slots;  /* delay slots are counted in WORDS */
        /* SHADOW-DADST pre-capture (read-only). */
/* sonde */
        /* PISTE-PC: step-by-step trace of a PC RANGE, with the real opcode as the core sees it and
         * the registers BEFORE execution. */
        int64_t a_avant_piste = s->a, b_avant_piste = s->b;
        consumed = c54x_exec_one_op(s, exec_op);
        if (s->cyc_tab) {
            uint16_t v = s->cyc_tab[exec_op];
            unsigned c = consumed == 0 ? (v >> 5) & 31u : v & 31u;   /* 0: the instruction set the PC */
            if (rpt_was_active) { if (s->cyc_rpt_suite && (v & 0x400)) c = 1; s->cyc_rpt_suite = true; }
            else s->cyc_rpt_suite = false;
            s->cyc_compte += c;
        }
        {
            /* Decoded only when an accumulator changed: the loop below skips unchanged ones anyway. */
            const bool acc_change = s->a != a_avant_piste || s->b != b_avant_piste;
            bool op_logique = acc_change && (((exec_op & 0xFC80) == 0xF080 || (exec_op & 0xFCF0) == 0xF030 || (exec_op & 0xFCF0) == 0xF040 || (exec_op & 0xFCF0) == 0xF050 || (exec_op & 0xFCFF) == 0xF063 || (exec_op & 0xFCFF) == 0xF064 || (exec_op & 0xFCFF) == 0xF065 || (exec_op & 0xFE00) == 0x1800 || (exec_op & 0xFE00) == 0x1A00 || (exec_op & 0xFE00) == 0x1C00 || (exec_op & 0xFEFC) == 0xF490) != 0);
            if (acc_change &&!(s->st1 & ST1_C16) && !op_logique) {
                for (int k = 0; k < 2; k++) {
                    int64_t *acc = k ? &s->b : &s->a;
                    if (*acc == (k ? b_avant_piste : a_avant_piste)) continue;
                    int64_t v = sext40(*acc);
                    if (v > 0x7FFFFFFFLL || v < -0x80000000LL) {
                        s->st0 |= k ? ST0_OVB : ST0_OVA;
                        if (s->st1 & ST1_OVM) *acc =(v < 0) ? (-2147483648) : 0x7FFFFFFFLL;
                    }
                }
            }
        }

        /* SP changes, logged only after init (insn > 490M). */

        #define SP_FLOOR 0x0080
        #undef SP_FLOOR

        /* DUAL-OP-INTERPRET diagnostic. */

        s->last_exec_pc = exec_pc;
        s->last_exec_op = exec_op;

        /* RPT: after executing an instruction while a repeat is active, re-execute the SAME
         * instruction (do not advance PC) until the count reaches 0. */
        if (s->rpt_active && !s->idle) {
            /* RPT #k repeats the next instruction k+1 times (TI SPRU172C). */
            if (!rpt_was_active) {
                /* The instruction just executed IS the RPT, so it must not consume a repetition. */
                s->cycles++;
                executed++;
                continue;
            }
            if (s->rpt_count > 0) {
                s->rpt_count--;
                /* Don't advance PC — re-execute same instruction next cycle */
                s->cycles++;
                executed++;
                continue;
            } else {
                s->rpt_active = false;
                s->par_set = false;
            }
        }

        if (consumed > 0)
            s->pc += consumed;
        s->pc &= 0xFFFF;  /* the C54x PC is 16 bits (23 with XPC, but it wraps at 16) */

        /* On-chip TIMER0 tick: the missing clock. */
        /* Under TINT0_MASTER the ROM is modelled as having configured and started the timer, so TIM
         * ticks despite TSS. */
        if (((!(s->data[TCR_ADDR] & TCR_TSS)) != 0)) {
            if (s->timer_psc == 0) {
                s->timer_psc = s->data[TCR_ADDR] & TCR_TDDR_MASK;
                if (s->data[TIM_ADDR] == 0) {
                    s->data[TIM_ADDR] = s->data[PRD_ADDR];
                    c54x_fire_tint(s);   /* SPRU131 5.1: TINT = bit 3 / vec 19 */
                } else {
                    s->data[TIM_ADDR]--;
                }
            } else {
                s->timer_psc--;
            }
        }

        /* Delayed-branch slot countdown, counted in WORDS, not instructions. */
        const uint16_t pc_sequentiel = (uint16_t)s->pc;   /* PC after `s->pc += consumed`, before any delayed commit */
        if (s->delay_slots > 0) {
            if (ds_before == 0) {
                /* The delayed branch's own iteration: decrement nothing; delay_slots (= 2) counts
                 * WORDS. */
            } else {
                int wexec = (consumed > 0) ? consumed : 1;
                if (s->delay_slots > wexec) s->delay_slots -= wexec;
                else                        s->delay_slots = 0;
                if (s->delay_slots == 0)
                    s->pc = s->delayed_pc;
            }
        }

        {
            if ((s->rptb_active != 0) && !s->rpt_active && consumed == 0 && exec_pc <= s->rea && s->data[s->sp] == (uint16_t)(s->rea + 1)) {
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
        const bool rptb_fin =(s->rptb_active && consumed > 0 && (uint16_t)s->pc == pc_sequentiel && exec_pc <= s->rea && (uint16_t)s->pc > s->rea);
        if (s->rptb_active && !s->rpt_active && rptb_fin) {
            if (s->brc > 0) {
                s->brc--;
                s->pc = s->rsa;
            } else {
                s->rptb_active = false;
                s->st1 &= ~ST1_BRAF;
            }
        }

        s->cycles++;
        s->insn_count++;

        executed++;

        /* SP-LEDGER: periodic dump to check that net_words tends to 0 over a long run - the
         * push/pop balance metric. */

        /* Yield only at an INTERRUPTIBLE point. */
        if (s->delay_slots == 0 && !s->rpt_active && ((executed >= 32768 && !(s->st1 & ST1_INTM)) || executed >= 131072)) {
            break;   /* clean, interruptible boundary: the main loop serves I/O and interrupts */
        }
    }
    return executed;
}
