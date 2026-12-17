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

static int g_a5_detail;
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
            /* [2026-12-17] ALSO A WHOLE NUMBER OF 51-MULTIFRAMES AWAY: the stream an instance reads can
             * slip by 51*k frames against the firmware's count (its BCCH/CCCH realignments only see the
             * position in the 51-multiframe). In clear nothing shows; ciphered, the BTS enciphered the
             * burst with ITS frame, so the downlink keystream must come from the frame of the burst
             * deposited (ft), or every ciphered block is lost (« quand j'appelle ça déco »). The uplink
             * keeps the firmware's COUNT: the bridge dates the uplink bursts with it. */
            int32_t r = d % 51; if (r > 25) r -= 51; if (r < -25) r += 51;
            if (d != 0 && r >= -3 && r <= 3) {
                static int32_t d_vu = 0;
                fn_dl = ft; a5.n_dl_bsp++;
                if ((d > 3 || d < -3) && d != d_vu) {
                    printf("  [a5] flux a %d trames du COUNT du firmware : keystream descendant pris sur fn %u\n", (int)d, ft);
                    fflush(stdout);
                }
                d_vu = d;
            }
            extern unsigned calypso_daram_last_fn;
        }
    }
    /* [2026-12-17] TRACE (CALYPSO_A5_TRACE, default 1): every new Kc, and every 500 computations the
     * spread between the COUNT the firmware gives (fn) and the BTS frame of the burst the BSP deposits
     * at this tick (ft): a ciphered connection whose keystream is taken on the wrong frame shows here. */
    {
        static int trace = -1; static uint8_t kc_vu[8]; static int kc_ok; static unsigned long h[9], n_h;
        if (trace < 0) { const char *e = getenv("CALYPSO_A5_TRACE"); trace = !(e && *e == '0'); }
        if (trace) {
            uint8_t k[8];
            for (int i = 0; i < 4; i++) { k[7 - 2 * i] = (uint8_t)(a5.kc[i] & 0xff); k[6 - 2 * i] = (uint8_t)(a5.kc[i] >> 8); }
            extern uint32_t calypso_trx_get_fn(void);
            extern int calypso_bsp_fn_bts_du_tick(uint32_t tick, uint32_t *fn);
            uint32_t ft2 = 0; int ok2 = calypso_bsp_fn_bts_du_tick(calypso_trx_get_fn(), &ft2);
            int32_t d2 = ok2 ? (int32_t)ft2 - (int32_t)fn : 99;
            if (!kc_ok || memcmp(kc_vu, k, 8)) {
                printf("  [a5-trace] new Kc %02x%02x%02x%02x%02x%02x%02x%02x A5/%u COUNT fn=%u bts=%u d=%d (calc %lu)\n",
                       k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7], algo, fn, ft2, (int)d2, a5.n_calculs);
                memcpy(kc_vu, k, 8); kc_ok = 1; memset(h, 0, sizeof h); n_h = 0; { const char *e = getenv("CALYPSO_A5_DETAIL"); g_a5_detail = (e && *e) ? atoi(e) : 0; }
            }
            if (g_a5_detail > 0) {
                g_a5_detail--;
                extern unsigned calypso_daram_last_fn;
                printf("  [a5-c] fn=%u p51=%u p26=%u bts=%u d=%d pris=%u depot=%u\n", fn, fn % 51u, fn % 26u,
                       ft2, (int)d2, fn_dl, calypso_daram_last_fn);
            }
            h[d2 >= -3 && d2 <= 3 ? d2 + 3 : (d2 == 99 ? 8 : 7)]++;
            if (++n_h % 500 == 0)
                printf("  [a5-trace] fn=%u d: -3:%lu -2:%lu -1:%lu 0:%lu +1:%lu +2:%lu +3:%lu hors:%lu sans:%lu\n",
                       fn, h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8]);
            fflush(stdout);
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

/* [2026-12-17] VOCODEUR NATIF (par defaut ; CALYPSO_VOC_NATIF=0 : celui de la ROM, emule). Le vocodeur FR
 * de la ROM libre (vocodeur.s) est un portage bit-exact de libgsm : emule instruction par instruction il
 * ne tenait pas le temps reel sur une instance (40 trames de retard par seconde en TCH, puis l'appel
 * tombe). A l'entree de fr_dec / fr_enc la ROM lit un port : ici libgsm fait le travail sur la memoire du
 * DSP (D_PAR -> D_S, E_SIN -> E_PAR, gsm_explode), meme resultat, et le port rend 1 : la ROM retourne.
 * voc_init ecrit le port 2832h : les deux etats libgsm repartent de zero, comme gsm_create(). */
#include <gsm.h>
#define VOC_PA_DEC   0x2830
#define VOC_PA_ENC   0x2831
#define VOC_PA_INIT  0x2832
#define VOC_D_PAR    0x6150
#define VOC_D_S      0x6270
#define VOC_E_SIN    0x6600
#define VOC_E_PAR    0x6740
static gsm g_voc_dec, g_voc_enc;
static int g_voc_on = -1;
static unsigned long g_voc_n[2];
static bool voc_natif(void)
{
    if (g_voc_on < 0) {
        const char *e = getenv("CALYPSO_VOC_NATIF");
        g_voc_on = !(e && *e == '0');
        printf("  [voc] vocodeur FR %s\n", g_voc_on ? "natif (libgsm)" : "de la ROM (emule)");
        fflush(stdout);
    }
    return g_voc_on;
}
static void voc_reset(void)
{
    if (g_voc_dec) gsm_destroy(g_voc_dec);
    if (g_voc_enc) gsm_destroy(g_voc_enc);
    g_voc_dec = gsm_create(); g_voc_enc = gsm_create();
}
static uint16_t voc_faire(C54xState *s, bool dec)
{
    if (!s || !voc_natif()) return 0;
    if (!g_voc_dec || !g_voc_enc) voc_reset();
    if (!g_voc_dec || !g_voc_enc) return 0;
    gsm_signal par[76], pcm[160];
    gsm_frame fr;
    if (dec) {
        for (int i = 0; i < 76; i++) par[i] = (gsm_signal)(int16_t)s->data[VOC_D_PAR + i];
        gsm_implode(g_voc_dec, par, fr);
        if (gsm_decode(g_voc_dec, fr, pcm) != 0) return 0;
        for (int i = 0; i < 160; i++) s->data[VOC_D_S + i] = (uint16_t)pcm[i];
    } else {
        for (int i = 0; i < 160; i++) pcm[i] = (gsm_signal)(int16_t)s->data[VOC_E_SIN + i];
        gsm_encode(g_voc_enc, pcm, fr);
        if (gsm_explode(g_voc_enc, fr, par) != 0) return 0;
        for (int i = 0; i < 76; i++) s->data[VOC_E_PAR + i] = (uint16_t)par[i];
    }
    if (++g_voc_n[dec ? 0 : 1] == 1 || g_voc_n[dec ? 0 : 1] % 5000 == 0) {
        printf("  [voc] natif : %lu trames decodees, %lu codees\n", g_voc_n[0], g_voc_n[1]);
        fflush(stdout);
    }
    return 1;
}

bool calypso_a5_portw(C54xState *s, uint16_t pa, uint16_t val)
{
    if (pa == VOC_PA_INIT) { if (voc_natif()) voc_reset(); return true; }
    if (pa < A5_PA_CTRL || pa > A5_PA_CNT1)
        return false;
    switch (pa) {
    case A5_PA_CTRL: {
        uint16_t avant = a5.ctrl;
        if (g_a5_detail > 0) {
            extern uint32_t calypso_trx_get_fn(void);
            extern int calypso_bsp_fn_bts_du_tick(uint32_t tick, uint32_t *fn);
            uint32_t ft = 0; calypso_bsp_fn_bts_du_tick(calypso_trx_get_fn(), &ft);
            printf("  [a5-w] bts=%u p51=%u ctrl %04x->%04x cnt=%04x %04x etat=%04x\n", ft, ft % 51u, avant, val, a5.cnt[0], a5.cnt[1], a5.etat);
        }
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
    if (pa == VOC_PA_DEC || pa == VOC_PA_ENC) { *out = voc_faire(s, pa == VOC_PA_DEC); return true; }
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
