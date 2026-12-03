/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * calypso_armio.c - Calypso ARMIO (0xFFFE4800): GPIO + matrix keypad.
 *
 * The Compal E88 / Motorola C123 keypad is modelled the way the firmware
 * sees it (calypso/keypad.c):
 *   - KBC (0x0c)        : driven columns, active low (bits 0-4); 0 = all
 *                          (idle state, where the IRQ is useful), 0xff = none;
 *   - KBR_LATCH (0x0a)  : rows read back, active low (bits 0-4): a key
 *                          (column c, row r) pulls row r to 0 while column c
 *                          is driven;
 *   - IRQ_KEYPAD_GPIO (8) : high level as long as a key is pressed AND all
 *                          columns are driven (KBC = 0). The firmware masks
 *                          the IRQ, scans column by column, then re-enables
 *                          it once everything is released.
 * Key number = column * 5 + row (board/compal/keymap.h: KEY_OK = 0,
 * KEY_UP = 1, ..., KEY_1 = 15, KEY_0 = 13, KEY_POWER = 24).
 *
 * Two input sources:
 *   - a Unix datagram socket (CALYPSO_KEYS_SOCK, default /tmp/calypso_keys.sock,
 *     "none" to not open it), one command per datagram:
 *         press <key> | release <key> | tap <key> [ms]
 *     <key>: 0-9, star, hash, menu, lsb, rsb, up, down, left, right, ok,
 *     power, or k<N> (raw number). This is what osmo-operator/tools/
 *     osmo-c123-gtk.py speaks (phone picture with clickable keys);
 *   - the keyboard of the QEMU graphical console (-display sdl): digits,
 *     arrows, Enter = menu, keypad Enter = ok, Esc = power, F1/F2 = soft
 *     keys, s = *, h = #.
 */

#include "qemu/osdep.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"
#include "hw/sysbus.h"
#include "hw/irq.h"
#include "ui/input.h"
#include "qom/object.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <fcntl.h>

#define TYPE_CALYPSO_ARMIO "calypso-armio"
OBJECT_DECLARE_SIMPLE_TYPE(CalypsoArmioState, CALYPSO_ARMIO)

#define ARMIO_LATCH_IN      0x00
#define ARMIO_LATCH_OUT     0x02
#define ARMIO_IO_CNTL       0x04
#define ARMIO_KBR_LATCH     0x0a
#define ARMIO_KBC           0x0c
#define ARMIO_GPIO_INT      0x16
#define ARMIO_GPIO_MASKIT   0x18

#define KEYS_SOCK_DEFAULT   "/tmp/calypso_keys.sock"
#define TAP_MS_DEFAULT      150
#define KEY_BITS            25          /* 5 columns x 5 rows */

struct CalypsoArmioState {
    SysBusDevice parent_obj;
    MemoryRegion iomem;
    qemu_irq irq;
    uint16_t latch_out, io_cntl, kbc, gpio_int, gpio_maskit;
    uint32_t keys;          /* bit c*5+r : touche enfoncee */
    uint32_t tap_mask;      /* touches a relacher a l'echeance de tap_timer */
    QEMUTimer *tap_timer;
    int sock;
    char *sock_path;
    bool debug;
};

/* ONE TABLE PER KEYPAD WIRING. The bit of a key is its number in the firmware's keymap
 * (column * 5 + row), and every board family has its own: osmocom-bb board/compal/keymap.h,
 * board/pirelli_dpl10/keymap.h, board/se_k2xx/keymap.h. With the Compal table for every board
 * the Pirelli answered the wrong key to each button ("ok" = bit 0 is its MENU, "1" = bit 15 its
 * UP...). CALYPSO_CLAVIER = compal (default) | pirelli | se_k2xx, set by the launcher from the
 * model. On the Pirelli and the K2xx the power button is not in the matrix (TWL3025, not
 * modelled): "power" is unknown there. */
struct armio_key { const char *name; int bit; };
static const struct armio_key keys_compal[] = {
    { "ok", 0 }, { "up", 1 }, { "down", 2 }, { "left", 3 }, { "right", 4 },
    { "3", 5 }, { "6", 6 }, { "9", 7 }, { "hash", 8 }, { "#", 8 }, { "rsb", 9 },
    { "2", 10 }, { "5", 11 }, { "8", 12 }, { "0", 13 }, { "menu", 14 },
    { "1", 15 }, { "4", 16 }, { "7", 17 }, { "star", 18 }, { "*", 18 },
    { "lsb", 19 }, { "power", 24 }, { NULL, 0 },
};
static const struct armio_key keys_pirelli[] = {
    { "menu", 0 }, { "lsb", 1 }, { "3", 2 }, { "2", 3 }, { "1", 4 },
    { "left", 5 }, { "rsb", 6 }, { "6", 7 }, { "5", 8 }, { "4", 9 },
    { "right", 10 }, { "ok", 11 }, { "9", 12 }, { "8", 13 }, { "7", 14 },
    { "up", 15 }, { "down", 16 }, { "hash", 17 }, { "#", 17 }, { "0", 18 },
    { "star", 19 }, { "*", 19 }, { "plus", 21 }, { "minus", 22 }, { "camera", 23 }, { NULL, 0 },
};
static const struct armio_key keys_se_k2xx[] = {
    { "lsb", 0 }, { "1", 1 }, { "4", 2 }, { "7", 3 }, { "star", 4 }, { "*", 4 },
    { "rsb", 5 }, { "2", 6 }, { "5", 7 }, { "8", 8 }, { "0", 9 },
    { "ok", 10 }, { "3", 11 }, { "6", 12 }, { "9", 13 }, { "hash", 14 }, { "#", 14 },
    { "down", 15 }, { "up", 16 }, { "left", 17 }, { "right", 18 }, { NULL, 0 },
};

static const struct armio_key *armio_keys(void)
{
    static const struct armio_key *t;
    if (!t) {
        const char *e = getenv("CALYPSO_CLAVIER");
        t = (e && !strcmp(e, "pirelli")) ? keys_pirelli :
            (e && !strcmp(e, "se_k2xx")) ? keys_se_k2xx : keys_compal;
        fprintf(stderr, "[armio] keypad wiring: %s\n",
                t == keys_pirelli ? "pirelli" : t == keys_se_k2xx ? "se_k2xx" : "compal");
    }
    return t;
}

static int armio_key_bit(const char *name)
{
    const struct armio_key *k;
    for (k = armio_keys(); k->name; k++) {
        if (!strcmp(k->name, name)) {
            return k->bit;
        }
    }
    if (name[0] == 'k' && name[1] >= '0' && name[1] <= '9') {
        int b = atoi(name + 1);
        return (b >= 0 && b < KEY_BITS) ? b : -1;
    }
    return -1;
}

static const char *armio_key_name(int bit)
{
    const struct armio_key *k;
    for (k = armio_keys(); k->name; k++) {
        if (k->bit == bit) {
            return k->name;
        }
    }
    return "?";
}

/* The Magnetite firmware (kpd driver, BOARD 41) masks the source through AI_MaskIT (bit
 * ARMIO_MASKIT_KBD = 1 in ARMIO_KBD_GPIO_MASKIT, 0x18), then activates a HISR that reads the
 * matrix. The mask must therefore gate the IRQ line, otherwise the CPU re-enters the IRQ in a
 * loop and the HISR never runs. The source is also mirrored in ARMIO_GPIO_INT (0x16). */
static void armio_update_irq(CalypsoArmioState *s)
{
    int active = (s->keys != 0) && ((s->kbc & 0x1f) == 0);
    int level = active && !(s->gpio_maskit & 0x1);
    s->gpio_int = active ? 0x1 : 0;
    qemu_set_irq(s->irq, level);
}

static void armio_set_key(CalypsoArmioState *s, int bit, bool down)
{
    uint32_t m = 1u << bit;
    if (down) {
        s->keys |= m;
    } else {
        s->keys &= ~m;
        s->tap_mask &= ~m;
    }
    if (s->debug) {
        fprintf(stderr, "[armio] key %s (k%d) %s -> keys=0x%07x kbc=0x%02x\n",
                armio_key_name(bit), bit, down ? "pressed" : "released",
                s->keys, s->kbc);
    }
    armio_update_irq(s);
}

static void armio_tap_expire(void *opaque)
{
    CalypsoArmioState *s = opaque;
    uint32_t m = s->tap_mask;
    int b;
    s->tap_mask = 0;
    for (b = 0; b < KEY_BITS; b++) {
        if (m & (1u << b)) {
            armio_set_key(s, b, false);
        }
    }
}

static void armio_command(CalypsoArmioState *s, char *line)
{
    char *cmd, *name, *arg, *save = NULL;
    int bit;

    cmd = strtok_r(line, " \t\r\n", &save);
    if (!cmd) {
        return;
    }
    name = strtok_r(NULL, " \t\r\n", &save);
    arg = strtok_r(NULL, " \t\r\n", &save);
    if (!name) {
        fprintf(stderr, "[armio] command without a key: '%s'\n", cmd);
        return;
    }
    bit = armio_key_bit(name);
    if (bit < 0) {
        fprintf(stderr, "[armio] unknown key: '%s'\n", name);
        return;
    }
    if (!strcmp(cmd, "press") || !strcmp(cmd, "down")) {
        armio_set_key(s, bit, true);
    } else if (!strcmp(cmd, "release") || !strcmp(cmd, "up")) {
        armio_set_key(s, bit, false);
    } else if (!strcmp(cmd, "tap")) {
        int ms = arg ? atoi(arg) : TAP_MS_DEFAULT;
        if (ms <= 0) {
            ms = TAP_MS_DEFAULT;
        }
        armio_set_key(s, bit, true);
        s->tap_mask |= 1u << bit;
        timer_mod(s->tap_timer, qemu_clock_get_ms(QEMU_CLOCK_VIRTUAL) + ms);
    } else {
        fprintf(stderr, "[armio] unknown command: '%s' (press|release|tap)\n", cmd);
    }
}

static void armio_sock_read(void *opaque)
{
    CalypsoArmioState *s = opaque;
    char buf[256];
    ssize_t n;

    while ((n = recv(s->sock, buf, sizeof(buf) - 1, 0)) > 0) {
        char *p, *nl;
        buf[n] = '\0';
        for (p = buf; p && *p; p = nl) {
            nl = strchr(p, '\n');
            if (nl) {
                *nl++ = '\0';
            }
            if (*p) {
                armio_command(s, p);
            }
        }
    }
}

static void armio_sock_open(CalypsoArmioState *s)
{
    const char *env = getenv("CALYPSO_KEYS_SOCK");
    struct sockaddr_un addr;
    int fd;

    s->sock = -1;
    s->sock_path = g_strdup(env && *env ? env : KEYS_SOCK_DEFAULT);
    if (!strcmp(s->sock_path, "none")) {
        return;
    }
    if (strlen(s->sock_path) >= sizeof(addr.sun_path)) {
        fprintf(stderr, "[armio] socket path too long: %s\n", s->sock_path);
        return;
    }
    fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (fd < 0) {
        fprintf(stderr, "[armio] socket : %s\n", strerror(errno));
        return;
    }
    unlink(s->sock_path);
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, s->sock_path);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "[armio] bind %s : %s\n", s->sock_path, strerror(errno));
        close(fd);
        return;
    }
    chmod(s->sock_path, 0666);
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    s->sock = fd;
    qemu_set_fd_handler(fd, armio_sock_read, NULL, s);
    fprintf(stderr, "[armio] C123 keypad: socket %s (press|release|tap <key> [ms])\n",
            s->sock_path);
}

/* ---- keyboard of the QEMU graphical console (-display sdl) -------------- */

static int armio_qcode_bit(int qcode)
{
    switch (qcode) {
    case Q_KEY_CODE_0: case Q_KEY_CODE_KP_0: return 13;
    case Q_KEY_CODE_1: case Q_KEY_CODE_KP_1: return 15;
    case Q_KEY_CODE_2: case Q_KEY_CODE_KP_2: return 10;
    case Q_KEY_CODE_3: case Q_KEY_CODE_KP_3: return 5;
    case Q_KEY_CODE_4: case Q_KEY_CODE_KP_4: return 16;
    case Q_KEY_CODE_5: case Q_KEY_CODE_KP_5: return 11;
    case Q_KEY_CODE_6: case Q_KEY_CODE_KP_6: return 6;
    case Q_KEY_CODE_7: case Q_KEY_CODE_KP_7: return 17;
    case Q_KEY_CODE_8: case Q_KEY_CODE_KP_8: return 12;
    case Q_KEY_CODE_9: case Q_KEY_CODE_KP_9: return 7;
    case Q_KEY_CODE_KP_MULTIPLY: case Q_KEY_CODE_S: return 18;
    case Q_KEY_CODE_H: return 8;
    case Q_KEY_CODE_UP: return 1;
    case Q_KEY_CODE_DOWN: return 2;
    case Q_KEY_CODE_LEFT: return 3;
    case Q_KEY_CODE_RIGHT: return 4;
    case Q_KEY_CODE_RET: return 14;
    case Q_KEY_CODE_KP_ENTER: case Q_KEY_CODE_O: return 0;
    case Q_KEY_CODE_ESC: case Q_KEY_CODE_P: return 24;
    case Q_KEY_CODE_F1: return 19;
    case Q_KEY_CODE_F2: return 9;
    default: return -1;
    }
}

static void armio_input_event(DeviceState *dev, QemuConsole *src, InputEvent *evt)
{
    CalypsoArmioState *s = CALYPSO_ARMIO(dev);
    InputKeyEvent *key = evt->u.key.data;
    int bit = armio_qcode_bit(qemu_input_key_value_to_qcode(key->key));
    if (bit >= 0) {
        armio_set_key(s, bit, key->down);
    }
}

static const QemuInputHandler armio_input_handler = {
    .name  = "Calypso C123 keypad",
    .mask  = INPUT_EVENT_MASK_KEY,
    .event = armio_input_event,
};

/* ---- registres ------------------------------------------------------------ */

static uint32_t armio_guest_pc(void)
{
    return (first_cpu && first_cpu->cc && first_cpu->cc->get_pc) ? (uint32_t)first_cpu->cc->get_pc(first_cpu) : 0;
}

static uint64_t armio_read(void *opaque, hwaddr offset, unsigned size)
{
    CalypsoArmioState *s = opaque;
    uint32_t rows = 0;
    int col;

    switch (offset) {
    case ARMIO_LATCH_IN:
        return 0;
    case ARMIO_LATCH_OUT:
        return s->latch_out;
    case ARMIO_IO_CNTL:
        return s->io_cntl;
    case ARMIO_KBR_LATCH:
        for (col = 0; col < 5; col++) {
            if (!(s->kbc & (1u << col))) {
                rows |= (s->keys >> (col * 5)) & 0x1f;
            }
        }
        if (s->debug) {
            static int nlec;
            if (nlec++ < 40 || nlec % 2000 == 0) {
                fprintf(stderr, "[armio] read KBR=0x%02x keys=0x%07x kbc=0x%02x (x%d) pc=0x%08x\n",
                        (~rows) & 0x1f, s->keys, s->kbc, nlec, armio_guest_pc());
            }
        }
        return (~rows) & 0x1f;
    case ARMIO_KBC:
        return s->kbc;
    case ARMIO_GPIO_INT:
        return s->gpio_int;
    case ARMIO_GPIO_MASKIT:
        return s->gpio_maskit;
    default:
        return 0;
    }
}

static void armio_write(void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    CalypsoArmioState *s = opaque;

    switch (offset) {
    case ARMIO_LATCH_OUT:
        s->latch_out = value;
        break;
    case ARMIO_IO_CNTL:
        s->io_cntl = value;
        break;
    case ARMIO_KBC:
        s->kbc = value & 0xff;
        if (s->debug) {
            static int necr;
            if (necr++ < 40 || necr % 2000 == 0) {
                fprintf(stderr, "[armio] write KBC=0x%02x (x%d) pc=0x%08x\n", s->kbc, necr, armio_guest_pc());
            }
        }
        armio_update_irq(s);
        break;
    case ARMIO_GPIO_INT:
        s->gpio_int = value;
        break;
    case ARMIO_GPIO_MASKIT:
        s->gpio_maskit = value;
        armio_update_irq(s);
        break;
    default:
        break;
    }
}

static const MemoryRegionOps armio_ops = {
    .read = armio_read,
    .write = armio_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};

static void armio_realize(DeviceState *dev, Error **errp)
{
    CalypsoArmioState *s = CALYPSO_ARMIO(dev);
    const char *dbg = getenv("CALYPSO_KEYS_DEBUG");

    s->debug = dbg && *dbg && strcmp(dbg, "0");
    s->kbc = 0;
    s->keys = 0;
    memory_region_init_io(&s->iomem, OBJECT(dev), &armio_ops, s, "calypso.armio", 0x100);
    sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->iomem);
    sysbus_init_irq(SYS_BUS_DEVICE(dev), &s->irq);
    s->tap_timer = timer_new_ms(QEMU_CLOCK_VIRTUAL, armio_tap_expire, s);
    armio_sock_open(s);
    qemu_input_handler_register(dev, &armio_input_handler);
}

static void armio_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    dc->realize = armio_realize;
    dc->desc = "Calypso ARMIO (GPIO + C123 matrix keypad)";
}

static const TypeInfo armio_info = {
    .name          = TYPE_CALYPSO_ARMIO,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(CalypsoArmioState),
    .class_init    = armio_class_init,
};

static void armio_register_types(void)
{
    type_register_static(&armio_info);
}

type_init(armio_register_types)
