/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/* calypso_vsp.c - voice serial port (VSP) of the Calypso DSP. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include "calypso_vsp.h"
#include "c54x_internal.h"
#include "hw/arm/calypso/calypso_debug.h"

typedef struct {
    uint32_t ecrit;
    uint32_t taille;
    int16_t  pcm[VSP_SHM_N];
} VspAnneau;

static VspAnneau *anneau_ouvrir(const char *nom)
{
    int fd = open(nom, O_RDWR | O_CREAT, 0666);
    if (fd < 0) return NULL;
    if (ftruncate(fd, sizeof(VspAnneau)) < 0) { close(fd); return NULL; }
    void *p = mmap(NULL, sizeof(VspAnneau), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return NULL;
    VspAnneau *a = p;
    a->taille = VSP_SHM_N;
    return a;
}

bool calypso_vsp_actif(void)
{
    static int on = -1;
    if (on < 0) {
        const char *e = calypso_getenv("CALYPSO_VSP");
        on = (e && *e == '1') ? 1 : 0;
        if (on) printf("  [vsp] voice port SP0 modelled (CALYPSO_VSP=1): DRR 0x20 <- %s, DXR 0x21 -> %s, IRQ 20\n",
                       VSP_SHM_UL, VSP_SHM_DL);
    }
    return on;
}

static struct {
    VspAnneau *ul, *dl;
    uint32_t   lu_ul;          /* read position in the UL ring */
    unsigned   reste;          /* 960/26 accumulator */
    unsigned long rint, arme, desarme, sous_ul, trames, saut_ul;
    long       dl_max, ul_max;
    uint32_t   file_ul_max;    /* largest UL read lag over the period */
} v;

long calypso_vsp_trame(C54xState *dsp, calypso_vsp_courir_fn courir, uint32_t fn)
{
    if (!calypso_vsp_actif() || !dsp || !dsp->running) return 0;
    {
        static int shm = -1;
        if (shm < 0) { const char *e = calypso_getenv("CALYPSO_VSP_SHM"); shm = !(e && *e == '0'); }
        if (shm && !v.ul) v.ul = anneau_ouvrir(VSP_SHM_UL);
        if (shm && !v.dl) v.dl = anneau_ouvrir(VSP_SHM_DL);
    }
    v.trames++;
    v.reste += 960;
    unsigned n = v.reste / 26;
    v.reste %= 26;
    long fait = 0;
    for (unsigned i = 0; i < n; i++) {
        uint16_t spc = dsp->data[VSP_SPC];
        bool arme = (dsp->imr & (1u << VSP_IT_BIT)) && (spc & 0xC0) == 0xC0;
        if (!arme) { v.desarme++; continue; }
        v.arme++;
        /* microphone sample -> DRR */
        int16_t ech = 0;
        if (v.ul) {
            uint32_t ecrit = __atomic_load_n(&v.ul->ecrit, __ATOMIC_ACQUIRE);
            /* BOUNDED read lag. */
            static uint32_t ul_max_ech;
            if (!ul_max_ech) {                ul_max_ech =960;  }
            uint32_t file = ecrit - v.lu_ul;
            if (file > v.file_ul_max) v.file_ul_max = file;
            if (file > ul_max_ech) { v.lu_ul = ecrit - ul_max_ech / 2; v.saut_ul++; }
            if (v.lu_ul != ecrit) ech = v.ul->pcm[v.lu_ul++ % VSP_SHM_N];
            else v.sous_ul++;
            if (abs(ech) > v.ul_max) v.ul_max = abs(ech);
        }
        if (!v.ul) {
            static FILE *fu; static int lu;
            if (!lu) { lu = 1; }
            if (fu && fread(&ech, 2, 1, fu) != 1) { rewind(fu); if (fread(&ech, 2, 1, fu) != 1) ech = 0; }
        }
        dsp->data[VSP_DRR] = (uint16_t)ech;
        c54x_interrupt_ex(dsp, VSP_IT_VEC, VSP_IT_BIT);
        if (dsp->idle && (dsp->ifr & dsp->imr) && !(dsp->st1 & 0x800)) dsp->idle = false;
        uint32_t avant = dsp->insn_count;
        if (!dsp->idle && courir) courir(dsp, 400);
        fait += dsp->insn_count - avant;
        v.rint++;
        /* DXR -> loudspeaker sample */
        int16_t sortie = (int16_t)dsp->data[VSP_DXR];
        {
            static FILE *f; static int lu;
            if (!lu) { lu = 1; }
            if (f) fwrite(&sortie, 2, 1, f);
        }
        if (abs(sortie) > v.dl_max) v.dl_max = abs(sortie);
        if (v.dl) {
            uint32_t w = v.dl->ecrit;
            v.dl->pcm[w % VSP_SHM_N] = sortie;
            __atomic_store_n(&v.dl->ecrit, w + 1, __ATOMIC_RELEASE);
        }
    }
    if (v.trames % 1000 == 0) {
        v.rint = v.arme = v.desarme = v.sous_ul = v.saut_ul = 0; v.dl_max = v.ul_max = 0; v.file_ul_max = 0;
    }
    return fait;
}
