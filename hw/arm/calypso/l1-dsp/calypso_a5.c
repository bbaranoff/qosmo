/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/* calypso_a5.c - the A5 coprocessor of the Calypso DSP, on the C54x I/O bus. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <osmocom/gsm/a5.h>
#include "calypso_c54x.h"
#include "calypso_a5.h"

#define A5_PA_CTRL    0x2800
#define A5_PA_TRACE   0x2801
#define A5_PA_ETAT    0x2802
#define A5_PA_KC0     0x2803
#define A5_PA_CNT0    0x2807
#define A5_PA_CNT1    0x2808
#define A5_PA_FLUX0   0x2809
#define A5_N_FLUX     16

#define A5_IT_VEC     27
#define A5_IT_BIT     11

static struct {
    uint16_t ctrl, kc[4], cnt[2], etat;
    uint16_t flux[A5_N_FLUX];
    unsigned long n_calculs;
    unsigned long n_recales;   /* COUNTs realigned to last deposit + 1 */
    unsigned long n_dl_bsp;    /* downlink stream taken at the BSP fn */
    uint32_t dernier_fn;       /* fn of the last computed A5/1-2 stream (coverage) */
    unsigned dernier_algo;
} a5;

/* For coverage (c54x_exe pont.c tx_tsp_publier): true if the coprocessor has computed an A5/1 or
 * A5/2 stream, *fn = the frame of that stream. */
bool calypso_a5_dernier(uint32_t *fn)
{
    if (!a5.dernier_algo)
        return false;
    *fn = a5.dernier_fn;
    return true;
}

/* 114 bits 0/1 -> 8 words, bit 15 of the first word = first bit. */
static void empaqueter(const ubit_t *b, uint16_t *w)
{
    memset(w, 0, 8 * sizeof(*w));
    for (int i = 0; i < 114; i++)
        if (b[i])
            w[i / 16] |= (uint16_t)(0x8000u >> (i % 16));
}

static void a5_calculer(C54xState *s, unsigned algo)
{
    uint8_t key[8];
    for (int i = 0; i < 4; i++) {
        key[7 - 2 * i] = (uint8_t)(a5.kc[i] & 0xff);
        key[6 - 2 * i] = (uint8_t)(a5.kc[i] >> 8);
    }
    unsigned t2 = a5.cnt[0] & 0x1f, t3 = (a5.cnt[0] >> 5) & 0x3f, t1 = a5.cnt[1] & 0x7ff;
    /* gsm_gsmtime2fn: T1, T2, T3 -> fn */
    uint32_t fn = 51u * 26u * t1 + 51u * (((int)t3 - (int)t2 + 26 * 3) % 26) + t3;
    /* COUNT ONE FRAME LATE: REALIGN TO THE NEXT DEPOSIT. */
    {
        extern unsigned calypso_daram_last_fn;
        unsigned p26 = fn % 26u;
        if (fn == calypso_daram_last_fn && (p26 == 12u || p26 == 25u)) {
            fn = (fn + 1u) % (2715648u);
            a5.n_recales++;
            t1 = fn / 1326u; t2 = fn % 26u; t3 = fn % 51u;
        }
    }

    /* DOWNLINK STREAM: THE FN OF THE BURST THE BSP DEPOSITS AT THIS TICK. */
    uint32_t fn_dl = fn;
    {
        extern uint32_t calypso_trx_get_fn(void);
        extern int calypso_bsp_fn_bts_du_tick(uint32_t tick, uint32_t *fn);
        uint32_t ft;
        if ((calypso_bsp_fn_bts_du_tick(calypso_trx_get_fn(), &ft) != 0)) {
            int32_t d = (int32_t)ft - (int32_t)fn;
            if (d >= -3 && d <= 3 && d != 0) { fn_dl = (uint32_t)((int32_t)ft +0); a5.n_dl_bsp++; }
            extern unsigned calypso_daram_last_fn;
        }
    }
    ubit_t dl[114], ul[114], dl2[114];
    if (osmo_a5((int)algo, key, fn, dl, ul) < 0) {
        memset(a5.flux, 0, sizeof a5.flux);
    } else {
        if (fn_dl != fn && osmo_a5((int)algo, key, fn_dl, dl2, NULL) == 0) memcpy(dl, dl2, sizeof dl);
        empaqueter(dl, &a5.flux[0]);
        empaqueter(ul, &a5.flux[8]);
        a5.dernier_fn = fn;
        a5.dernier_algo = algo;
    }
    a5.etat |= 0x0001;
    /* On stdout (dsp.log): the stderr of c54x_exe is not read. */
    {
        static uint8_t kc_prec[8]; static int kc_vu;
        bool change = !kc_vu || memcmp(kc_prec, key, 8) != 0;
        if (a5.n_calculs < 8 || change || (a5.n_calculs % 500) == 0) {
            extern unsigned calypso_daram_last_fn;
        }
        memcpy(kc_prec, key, 8); kc_vu = 1;
    }
    {
        extern unsigned calypso_daram_last_fn;
        static unsigned long hist[26][5];
        int e = (int)(fn - calypso_daram_last_fn);
        hist[fn % 26u][e >= -1 && e <= 2 ? e + 1 : 4]++;
        if (a5.n_calculs && (a5.n_calculs % 2000) == 0) {
            for (int p = 0; p < 26; p++)
                ;
            memset(hist, 0, sizeof hist);
        }
    }
    a5.n_calculs++;
    /* End of computation: the 0xb19d ISR collects the stream. */
    if (s)
        s->ifr |= (uint16_t)(1u << A5_IT_BIT);
}

bool calypso_a5_portw(C54xState *s, uint16_t pa, uint16_t val)
{
    if (pa < A5_PA_CTRL || pa > A5_PA_CNT1)
        return false;
    switch (pa) {
    case A5_PA_CTRL: {
        uint16_t avant = a5.ctrl;
        a5.ctrl = val;
        if (val == 0) {
            a5.etat = 0;
        } else if ((val & 0x0001) && !(avant & 0x0001)) {
            unsigned algo = (val >> 2) & 3;
            if (algo == 1 || algo == 2) {
                a5_calculer(s, algo);
            } else {
                memset(a5.flux, 0, sizeof a5.flux);
                a5.etat |= 0x0001;
                if (s) s->ifr |= (uint16_t)(1u << A5_IT_BIT);
            }
        }
        return true;
    }
    case A5_PA_CNT0: a5.cnt[0] = val; return true;
    case A5_PA_CNT1: a5.cnt[1] = val; return true;
    case A5_PA_TRACE:
    case A5_PA_ETAT:
        return true;
    default:
        a5.kc[pa - A5_PA_KC0] = val;
        return true;
    }
}

bool calypso_a5_portr(C54xState *s, uint16_t pa, uint16_t *out)
{
    (void)s;
    if (pa < A5_PA_CTRL || pa >= A5_PA_FLUX0 + A5_N_FLUX)
        return false;
    if (pa >= A5_PA_FLUX0)
        *out = a5.flux[pa - A5_PA_FLUX0];
    else if (pa == A5_PA_ETAT)
        *out = a5.etat;
    else if (pa == A5_PA_CTRL)
        *out = a5.ctrl;
    else if (pa == A5_PA_TRACE)
        *out = 0;
    else if (pa <= A5_PA_KC0 + 3)
        *out = a5.kc[pa - A5_PA_KC0];
    else
        *out = a5.cnt[pa - A5_PA_CNT0];
    return true;
}
