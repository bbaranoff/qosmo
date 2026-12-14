# lighting.gdb - gdb functions that light the page « Puces » of osmo-gtk (the chips of the phone).
# Sourced by default by the telnet console (tools/gdb-telnet.py: telnet 0 44444); by hand:
#     gdb-multiarch layer1.highram.elf -ex 'target remote :1235' -x lighting.gdb
#
#   lighting [DELAI_S] [TOURS]   every register row blinks, one after the other, with the value gdb
#                                reads in the ARM (stopped for the reads only, a few ms)
#   cours-sb [TENUE_S]           the lesson: follows the firmware from the request of the mobile to the
#                                decoded synchronisation burst (SB). At each stage a breakpoint reads
#                                the registers involved, the chips light up and a subtitle says what
#                                happens. The ARM is never held: a breakpoint reads and lets it go.
#                                (the stages come when the mobile searches a cell: start `mobile` after)
#   cours-fin                    removes the breakpoints of the lesson
#
# What gdb reads: the ARM registers, the API RAM (shared memory), the peripheral registers a read does
# not disturb. Not read: registers a read changes (SIM DRX/IT, UART RHR) and the rows that are counters
# or belong to a chip without ARM address (TRF6151, Iota...) - those blink without a value.
# Each event is one JSON line appended to /dev/shm/calypso_gdb_puces.jsonl, which the page plays in order.
python
import json
import os
import time

import gdb

LIGHTING_FICHIER = os.environ.get("LIGHTING_FICHIER", "/dev/shm/calypso_gdb_puces.jsonl")
# (row of the page, what gdb reads: "$reg", an address (16 bits), or None), in the order of the sheet
LIGHTING_RANGS = [
    ("ant.tx", None), ("asm.mode", None), ("pa.tx", None), ("vcxo.afc", None),
    ("trf.arfcn", None), ("trf.gain", None), ("trf.mode", None), ("trf.n", None),
    ("iota.afc", None), ("iota.bul", None), ("iota.vdl", None), ("iota.vul", None), ("audio.dl", None),
    ("dsp.page", 0xFFD001A8), ("dsp.fb", 0xFFD001F0), ("dsp.toa", 0xFFD001F4), ("dsp.pm", 0xFFD001F6), ("dsp.err", 0xFFD001AA),
    ("tpu.fn", None), ("tpu.offset", 0xFFFF100C), ("tpu.synchro", 0xFFFF100E), ("tsp.n", None),
    ("api.w_task_d", 0xFFD00000), ("api.w_burst_d", 0xFFD00002), ("api.w_task_u", 0xFFD00004), ("api.w_task_md", 0xFFD00008),
    ("api.w_task_ra", 0xFFD0000E), ("api.w_afc", 0xFFD0001E), ("api.r_task_d", 0xFFD00050), ("api.r_toa", 0xFFD00060),
    ("api.r_pm", 0xFFD00062), ("api.r_angle", 0xFFD00064), ("api.r_snr", 0xFFD00066), ("api.r_sch", 0xFFD0006E),
    ("sim.conf1", 0xFFFE0004), ("sim.tx", None), ("carte.rx", None),
    ("arm.pc", "$pc"), ("arm.lr", "$lr"), ("arm.sp", "$sp"), ("arm.psr", "$cpsr"),
    ("inth.pend", 0xFFFFFA00), ("inth.mask", 0xFFFFFA08), ("armio.out", 0xFFFE4802), ("armio.kbr", 0xFFFE480A),
    ("uwire.n", None), ("uart.n", None), ("mem.adr", None), ("lcd.seq", None), ("lcd.taille", None), ("hote.n", None),
]
LIGHTING_SOURCE = dict(LIGHTING_RANGS)


def lighting_mot(adr):
    try:
        return int.from_bytes(bytes(gdb.selected_inferior().read_memory(adr, 2)), "little")
    except gdb.error:
        return None


def lighting_lire(cles=None):
    pas = []
    for cle in (cles if cles is not None else [c for c, _q in LIGHTING_RANGS]):
        quoi, v = LIGHTING_SOURCE.get(cle), None
        try:
            if isinstance(quoi, str):
                v = int(gdb.parse_and_eval(quoi)) & 0xFFFFFFFF
            elif quoi is not None:
                v = lighting_mot(quoi)
        except gdb.error:
            v = None
        pas.append([cle, v])
    return pas


def lighting_publier(pas, delai=0.25, tours=1, texte="", puces=(), tenue=0.0, titre=""):
    with open(LIGHTING_FICHIER, "a") as f:
        f.write(json.dumps({"t": time.time(), "delai": delai, "tours": tours, "pas": pas, "titre": titre,
                            "texte": texte, "puces": list(puces), "tenue": tenue}) + "\n")


def lighting_arrete(f):
    """Runs f() with the ARM stopped, and lets it go again if it was running."""
    t = gdb.selected_thread()
    if t is None:
        raise gdb.GdbError("pas de cible (target remote 127.0.0.1:1235)")
    if not t.is_running():
        f()
        return

    def arret(_ev):
        gdb.events.stop.disconnect(arret)
        try:
            f()
        finally:
            gdb.post_event(lambda: gdb.execute("continue &"))
    gdb.events.stop.connect(arret)
    gdb.execute("interrupt")


class Lighting(gdb.Command):
    """lighting [DELAI_S] [TOURS] : chaque rang de la page « Puces » d osmo-gtk clignote, l un apres
l autre, avec la valeur lue par gdb dans l ARM (arrete le temps des lectures, repris aussitot)."""

    def __init__(self):
        super().__init__("lighting", gdb.COMMAND_USER)

    def invoke(self, arg, _tty):
        a = arg.split()
        try:
            delai = float(a[0]) if a else 0.25
            tours = int(a[1]) if len(a) > 1 else 1
        except ValueError:
            raise gdb.GdbError("lighting [DELAI_S] [TOURS]")

        def faire():
            pas = lighting_lire()
            lighting_publier(pas, delai, tours)
            print("lighting : %d rangs, %d lus par gdb, %.2f s chacun, %d tour(s) - page « Puces », telephone 1"
                  % (len(pas), sum(1 for _c, v in pas if v is not None), delai, tours))
            for cle, v in pas:
                if v is not None:
                    print("  %-14s %s" % (cle, ("%08x" % v) if cle.startswith("arm.") else ("%04x" % v)))
        lighting_arrete(faire)


# ── the lesson: from the request of the mobile to the synchronisation burst ─────────────────────
class Cours:
    points, etape, tenue = [], 0, 7.0

    @classmethod
    def dire(cls, titre, texte, puces, cles):
        lighting_publier(lighting_lire(cles), 0.35, 1, texte, puces, cls.tenue, titre)
        print("cours-sb : %s" % titre)

    @classmethod
    def fin(cls):
        for b in cls.points:
            try:
                b.delete()
            except RuntimeError:
                pass
        cls.points, cls.etape = [], 0


class Etape(gdb.Breakpoint):
    """A stage of the lesson: reads, publishes, and never holds the ARM (stop() is False)."""

    def __init__(self, fonction, rang, faire):
        super().__init__(fonction, internal=True)
        self.rang, self.faire = rang, faire

    def stop(self):
        if Cours.etape == self.rang:
            try:
                if self.faire() is not False:
                    Cours.etape += 1
            except gdb.error as e:
                print("cours-sb : %s" % e)
        return False


def _r(n):
    return int(gdb.parse_and_eval("$r%d" % n)) & 0xFFFFFFFF


def _e_demande():
    arfcn = None
    try:                                   # l1s_fbsb_req(base_fn, struct l1ctl_fbsb_req *): band_arfcn, big endian
        m = bytes(gdb.selected_inferior().read_memory(_r(1), 2))
        arfcn = ((m[0] << 8) | m[1]) & 0x3FF
    except gdb.error:
        pass
    Cours.dire("1. La demande", "Le PC (mobile, couche 2/3) demande au téléphone de chercher une cellule%s. "
               "La demande, L1CTL_FBSB_REQ, arrive par le câble série : hôte → UART → ARM."
               % ("" if arfcn is None else " sur l'ARFCN %d" % arfcn), ("hote", "uart", "arm"),
               ["hote.n", "uart.n", "arm.pc", "arm.lr", "arm.sp", "arm.psr"])


def _e_synthe():
    Cours.dire("2. La radio", "L'ARM règle la radio sur l'ARFCN %d. Il ne parle pas au TRF6151 lui-même : il programme "
               "le TPU, le séquenceur, qui enverra le mot série (TSP) à l'instant voulu de la trame." % (_r(0) & 0x3FF),
               ("arm", "tpu", "tsp", "trf"), ["tpu.fn", "tpu.offset", "tpu.synchro", "tsp.n", "trf.arfcn", "trf.gain", "trf.n"])


def _e_fb_cmd():
    Cours.dire("3. La tâche FB", "L'ARM écrit dans l'API RAM, la mémoire qu'il partage avec le DSP, la tâche « burst de "
               "fréquence » (d_task_md = 5) et ouvre la fenêtre de réception : antenne → TRF6151 → Iota → DSP.",
               ("arm", "api", "dsp", "ant", "asm", "trf", "iota"),
               ["api.w_task_md", "ant.tx", "asm.mode", "trf.mode", "iota.bul", "dsp.page"])


def _e_fb_resp():
    if not lighting_mot(0xFFD001F0):       # d_fb_det: not found yet, the firmware tries again
        return False
    Cours.dire("4. Le FB est trouvé", "Le DSP a reconnu le burst de fréquence, une sinusoïde pure : d_fb_det = 1. Il rend "
               "l'instant d'arrivée (TOA), la puissance (PM), et l'angle, qui mesure l'erreur de fréquence du téléphone.",
               ("dsp", "api"), ["dsp.fb", "dsp.toa", "dsp.pm", "api.r_angle", "api.r_snr"])


def _e_afc():
    Cours.dire("5. L'horloge se cale", "L'ARM corrige son horloge avec cet angle : l'AFC. La consigne part vers le "
               "convertisseur de l'Iota, qui tire le quartz 26 MHz (VCTCXO) sur la fréquence de la station de base.",
               ("arm", "api", "iota", "vcxo"), ["api.w_afc", "iota.afc", "vcxo.afc"])


def _e_sb_cmd():
    Cours.dire("6. La tâche SB", "La fréquence est calée. L'ARM commande maintenant la tâche « burst de synchronisation » "
               "(d_task_md = 6) : le SB porte l'identité de la cellule et le numéro de trame.",
               ("arm", "api", "dsp", "tpu"), ["api.w_task_md", "tpu.fn", "tpu.synchro", "dsp.page"])


def _e_sb_resp():
    try:
        a = [int(gdb.parse_and_eval("dsp_api.db_r->a_sch[%d]" % i)) & 0xFFFF for i in range(5)]
    except gdb.error:
        a = [lighting_mot(0xFFD0006E + 2 * i) or 0 for i in range(5)]
    if a[0] & 0x100:                       # B_SCH_CRC: not decoded, the firmware tries again
        return False
    sb = a[3] | (a[4] << 16)
    bsic = (sb >> 2) & 0x3F
    Cours.dire("7. Le SB est décodé", "Le DSP a décodé le burst de synchronisation : a_sch donne le BSIC (%d : NCC %d, "
               "BCC %d) et le numéro de trame. Le téléphone est synchronisé en fréquence et en temps : il peut lire le BCCH."
               % (bsic, bsic >> 3, bsic & 7), ("dsp", "api", "arm", "tpu"),
               ["api.r_sch", "api.r_toa", "api.r_snr", "tpu.offset", "tpu.synchro"])
    gdb.post_event(Cours.fin)


class CoursSb(gdb.Command):
    """cours-sb [TENUE_S] : le cours jusqu au burst de synchronisation. Pose les points d arret (ils ne
retiennent pas l ARM), puis chaque etape allume ses puces et son sous-titre dans la page « Puces ».
Les etapes viennent quand le mobile cherche une cellule : lancer `mobile` apres cette commande."""

    def __init__(self):
        super().__init__("cours-sb", gdb.COMMAND_USER)

    def invoke(self, arg, _tty):
        try:
            Cours.tenue = float(arg) if arg.strip() else 7.0
        except ValueError:
            raise gdb.GdbError("cours-sb [TENUE_S]")

        def faire():
            Cours.fin()
            lighting_publier(lighting_lire(["arm.pc", "arm.lr", "arm.sp", "arm.psr"]), 0.35, 1,
                             "gdb est branché sur l'ARM du Calypso, émulé par QEMU. Chaque étape qui suit est un point d'arrêt "
                             "dans le firmware : gdb lit les registres, les puces concernées s'allument, et l'ARM repart.",
                             ("arm", "mem"), Cours.tenue, "Le cours : de la demande au burst de synchronisation")
            for i, (f, g) in enumerate((("l1s_fbsb_req", _e_demande), ("trf6151_set_arfcn", _e_synthe),
                                        ("l1s_fbdet_cmd", _e_fb_cmd), ("l1s_fbdet_resp", _e_fb_resp),
                                        ("afc_correct", _e_afc), ("l1s_sbdet_cmd", _e_sb_cmd), ("l1s_sbdet_resp", _e_sb_resp))):
                Cours.points.append(Etape(f, i, g))
            print("cours-sb : %d points d arret poses ; les etapes viennent quand le mobile cherche une cellule" % len(Cours.points))
        lighting_arrete(faire)


class CoursFin(gdb.Command):
    """cours-fin : retire les points d arret du cours."""

    def __init__(self):
        super().__init__("cours-fin", gdb.COMMAND_USER)

    def invoke(self, _arg, _tty):
        lighting_arrete(Cours.fin)


Lighting()
CoursSb()
CoursFin()
end
