/*
 * busring.c - TCG plugin: ring of the BUS ACCESSES of the ARM, with the instruction that made them.
 *
 * Why. The chip viewer (osmo-operator/tools/IC-gtk.py) drew a value "travelling" whenever a
 * polled register had changed: an animation, not what the firmware did. Here every load or store
 * of the ARM into the peripheral space (API RAM 0xFFD00000 and the strobes above, 0xFFFExxxx,
 * 0xFFFFxxxx) is one record: time, PC, address, value, width, direction. The disassembly of the
 * instruction is written ONCE, at its first access, into a side table. The viewer draws each
 * record on the wire between the ARM and the chip addressed and shows its instruction on a click.
 *
 * Loading:  -plugin libbusring.so[,anneau=/dev/shm/calypso_bus][,entries=N][,bas=0xffd00000]
 *   anneau  : the ring; its disassembly table is <anneau>.asm, one line per instruction:
 *             "pc<TAB>size<TAB>bytes in memory order<TAB>text" (size 2 = Thumb, 4 = ARM)
 *   entries : power of 2 (default 65536 = 2 MiB)
 *   bas     : lowest address recorded (everything above is peripheral space on the Calypso)
 *
 * File:  64-byte header { magic "BUSRNG01", entries, count, bas } then entries x 32 bytes:
 *        { uint64 t_ns (CLOCK_MONOTONIC) ; uint32 pc ; uint32 addr ; uint64 val ;
 *          uint8 size ; uint8 store ; uint16 reserve ; uint32 repeats }
 * A SPIN LOOP IS ONE RECORD: an instruction that repeats the same access (same address, same
 * value) within 5 ms only increments `repeats` of its last record (the TI idle loop writes
 * CNTL_ARM_CLK a million times a second).
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <inttypes.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <glib.h>
#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

typedef struct {
    char     magic[8];
    uint64_t entries;
    uint64_t count;
    uint64_t bas;
    uint64_t reserve[4];
} BusHdr;

typedef struct {
    uint64_t t_ns;
    uint32_t pc;
    uint32_t addr;
    uint64_t val;
    uint8_t  size;
    uint8_t  store;
    uint16_t reserve;
    uint32_t repeats;
} BusEnt;

typedef struct {
    uint32_t pc;
    char    *texte;         /* disassembly, freed once written */
    uint32_t addr;          /* last access recorded for this instruction */
    uint64_t val;
    uint64_t t_ns;
    BusEnt  *dernier;
    uint64_t dernier_i;
    uint8_t  store;
    uint8_t  ecrit;
} Insn;

static BusHdr  *g_hdr;
static BusEnt  *g_ring;
static uint64_t g_mask;
static uint64_t g_bas = 0xffd00000ull;
static FILE    *g_asm;
static GMutex   g_verrou;

static inline uint64_t valeur(qemu_plugin_meminfo_t info)
{
    qemu_plugin_mem_value v = qemu_plugin_mem_get_value(info);
    switch (v.type) {
    case QEMU_PLUGIN_MEM_VALUE_U8:  return v.data.u8;
    case QEMU_PLUGIN_MEM_VALUE_U16: return v.data.u16;
    case QEMU_PLUGIN_MEM_VALUE_U32: return v.data.u32;
    case QEMU_PLUGIN_MEM_VALUE_U64: return v.data.u64;
    default:                        return v.data.u128.low;
    }
}

static void acces(unsigned int vcpu, qemu_plugin_meminfo_t info, uint64_t vaddr, void *udata)
{
    if (vaddr < g_bas) {
        return;
    }
    Insn *in = udata;
    uint64_t val = valeur(info);
    uint8_t store = qemu_plugin_mem_is_store(info);
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t t = (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;

    g_mutex_lock(&g_verrou);
    if (in->dernier && in->addr == (uint32_t)vaddr && in->val == val && in->store == store
        && t - in->t_ns < 5000000ull && g_hdr->count - in->dernier_i < g_hdr->entries) {
        in->dernier->repeats++;
        g_mutex_unlock(&g_verrou);
        return;
    }
    if (!in->ecrit) {
        in->ecrit = 1;
        fprintf(g_asm, "%08x\t%s\n", in->pc, in->texte ? in->texte : "0\t\t");
        fflush(g_asm);
        g_free(in->texte);
        in->texte = NULL;
    }
    uint64_t i = g_hdr->count;
    BusEnt *e = &g_ring[i & g_mask];
    e->t_ns = t;
    e->pc = in->pc;
    e->addr = (uint32_t)vaddr;
    e->val = val;
    e->size = 1u << qemu_plugin_mem_size_shift(info);
    e->store = store;
    e->reserve = 0;
    e->repeats = 0;
    in->addr = (uint32_t)vaddr; in->val = val; in->store = store; in->t_ns = t;
    in->dernier = e; in->dernier_i = i;
    __atomic_store_n(&g_hdr->count, i + 1, __ATOMIC_RELEASE);
    g_mutex_unlock(&g_verrou);
}

static GHashTable *g_insns;     /* pc -> Insn: a block retranslated keeps its instruction */

static void tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t k = 0; k < n; k++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, k);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        g_mutex_lock(&g_verrou);
        Insn *in = g_hash_table_lookup(g_insns, GUINT_TO_POINTER((guint)pc));
        if (!in) {
            in = g_new0(Insn, 1);
            in->pc = (uint32_t)pc;
            /* raw bytes first (this QEMU may be built without capstone: empty disassembly),
             * the reader disassembles them itself when the text is missing */
            uint8_t oct[4] = {0};
            size_t no = qemu_plugin_insn_data(insn, oct, sizeof oct);
            g_autofree char *dis = qemu_plugin_insn_disas(insn);
            in->texte = g_strdup_printf("%zu\t%02x%02x%02x%02x\t%s", no, oct[0], oct[1], oct[2], oct[3],
                                        dis ? dis : "");
            g_hash_table_insert(g_insns, GUINT_TO_POINTER((guint)pc), in);
        }
        g_mutex_unlock(&g_verrou);
        qemu_plugin_register_vcpu_mem_cb(insn, acces, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW, in);
    }
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                                           int argc, char **argv)
{
    const char *file = "/dev/shm/calypso_bus";
    uint64_t entries = 1u << 16;
    for (int i = 0; i < argc; i++) {
        g_auto(GStrv) tok = g_strsplit(argv[i], "=", 2);
        if (!tok[0] || !tok[1]) { fprintf(stderr, "busring: option invalide %s\n", argv[i]); return -1; }
        if (!strcmp(tok[0], "anneau") || !strcmp(tok[0], "ring")) file = g_strdup(tok[1]);
        else if (!strcmp(tok[0], "entries")) entries = g_ascii_strtoull(tok[1], NULL, 0);
        else if (!strcmp(tok[0], "bas")) g_bas = g_ascii_strtoull(tok[1], NULL, 0);
        else { fprintf(stderr, "busring: option inconnue %s\n", tok[0]); return -1; }
    }
    if (entries < 1024 || (entries & (entries - 1))) {
        fprintf(stderr, "busring: entries doit etre une puissance de 2 >= 1024\n"); return -1;
    }
    size_t sz = sizeof(BusHdr) + entries * sizeof(BusEnt);
    int fd = open(file, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0 || ftruncate(fd, sz) < 0) { perror("busring: open/ftruncate"); return -1; }
    void *m = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED) { perror("busring: mmap"); return -1; }
    g_autofree char *asm_file = g_strdup_printf("%s.asm", file);
    g_asm = fopen(asm_file, "w");
    if (!g_asm) { perror("busring: table asm"); return -1; }
    g_hdr = m;
    memcpy(g_hdr->magic, "BUSRNG01", 8);
    g_hdr->entries = entries;
    g_hdr->count = 0;
    g_hdr->bas = g_bas;
    g_ring = (BusEnt *)((char *)m + sizeof(BusHdr));
    g_mask = entries - 1;
    g_insns = g_hash_table_new(NULL, NULL);
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_trans);
    fprintf(stderr, "busring: anneau de %" PRIu64 " acces dans %s (>= 0x%" PRIx64 "), table %s\n",
            entries, file, g_bas, asm_file);
    return 0;
}
