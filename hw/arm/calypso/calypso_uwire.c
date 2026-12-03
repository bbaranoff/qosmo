/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * calypso_uwire.c - the Calypso uWire controller (0xFFFE4000) and, behind
 * its chip select 0, the 96x64 colour LCD of the Motorola C139/C140.
 *
 * Written for FreeCalypso Magnetite (c139 target, hybrid-ui-vo config):
 * its r2d driver (src/cs/drivers/drv_app/r2d/lcds/c139/) talks to the LCD
 * in 9-bit words on uWire CS0, bit 8 = data (1) or command (0):
 *   - command 0x10/0x11 = window start (x, y), 0x12/0x13 = window end,
 *     0x14/0x15 = cursor; each command is followed by ONE parameter word
 *     (bit 8 set). 0x3F, 0x20, 0x31 (init) are accepted without effect;
 *   - data outside a command: two bytes per pixel (high then low), RGB565,
 *     the cursor advances in x, then returns to xstart and moves to the next
 *     row at the end of the window.
 * The firmware only displays a centred 84x48 UI (TI "C-Sample"): border
 * 0x5555, white 0xFFFF, black 0x0000.
 *
 * uWire registers (16 bits): 0x00 TDR/RDR (left-aligned data), 0x02 CSR
 * (bit 13 START, bit 12 CS_CMD, bits 10-11 CS index, bits 5-9 number of
 * bits written, bit 14 CSRB busy: always 0 here), 0x04/0x06/0x08 SR1-3.
 *
 * Outputs, as in calypso_st7558.c: the QEMU console (-display sdl, x3) and
 * a shared image CALYPSO_LCD_SHM (default /dev/shm/calypso_lcd, "none"):
 * 32-byte header (magic "C139LCD", width, height, bytes per pixel = 2,
 * flags, counter) then 96 x 64 x 2 bytes RGB565 little-endian.
 * tools/osmo-c123-gtk.py recognises both magics.
 *
 * Enabling: property "c139-lcd" (calypso_soc.c sets it when
 * CALYPSO_LCD=c139); without it the controller silently swallows the words.
 */

#include "qemu/osdep.h"
#include "exec/address-spaces.h"
#include "qemu/timer.h"
#include "hw/sysbus.h"
#include "hw/qdev-properties.h"
#include "ui/console.h"
#include "qom/object.h"
#include <sys/stat.h>
#include <fcntl.h>

#define TYPE_CALYPSO_UWIRE "calypso-uwire"
OBJECT_DECLARE_SIMPLE_TYPE(CalypsoUwireState, CALYPSO_UWIRE)

#define UW_TDR   0x00
#define UW_CSR   0x02
#define UW_SR1   0x04
#define UW_SR2   0x06
#define UW_SR3   0x08

#define CSR_START   (1 << 13)
#define CSR_CS_CMD  (1 << 12)
#define CSR_CSRB    (1 << 14)

#define LCD_W     96            /* C139 / TD014 / SSD1963 */
#define LCD_H     64
#define LCD_MAX   132           /* largest panel modelled (Pirelli: 128x128) */

/* [2026-12-03] THE COLOUR PANELS OF THE OTHER osmocom-bb BOARDS (property "lcd-type",
 * calypso_soc.c reads CALYPSO_LCD). All publish the same shared image as the C139
 * (magic "C139LCD", width, height, RGB565), so the phone window shows them as is.
 *   1  c139 / td014   Motorola C139/C140 (compal_e86): uWire CS0, cursor 0x10-0x15,
 *                     16-bit pixels in two words (Magnetite r2d and osmocom fb_td014.c)
 *   2  ssd1963        Sony Ericsson J100i (se_j100, fb_ssd1963.c): uWire CS0, column
 *                     0x2a, page 0x2b, RAM write 0x2c, one RGB332 byte per pixel
 *   3  ssd1783        Motorola C155 (compal_e99, fb_ssd1783.c): uWire CS0, column 0x15,
 *                     page 0x75, RAM write 0x5c, RGB332 with bits 7 and 5 swapped; 98x67
 *   4  s6b33b1x       Pirelli DP-L10 (fb_s6b33b1x.c): NOT on uWire but on CS4
 *                     (0x02800000): commands and parameters at +0 (column 0x42, page
 *                     0x43, two parameters each), RGB565 pixels at +2; 128x128
 *   5  k2xx           Sony Ericsson K200i/K220i (se_k2xx, fb_k2xx.c): same controller
 *                     family on CS3 (0x02000000) behind a CL761: commands at +0 (column
 *                     0x43, page 0x42), pixels at +2 written TWICE, one « RBG323 » byte;
 *                     +4/+6 are the CL761 registers (ignored); 128x128 */
enum { LCD_AUCUN, LCD_C139, LCD_SSD1963, LCD_SSD1783, LCD_S6B33B1X, LCD_K2XX };
#define MAGNIFY   3
#define SHM_DEFAULT "/dev/shm/calypso_lcd"
#define SHM_HDR   32
#define FLUSH_MS  40

struct CalypsoUwireState {
    SysBusDevice parent_obj;
    MemoryRegion iomem;
    uint16_t tdr, csr, sr1, sr2, sr3;
    bool lcd_enabled;
    uint32_t lcd_type;
    int w, h;
    int np;             /* parameters received for the current command */
    bool ecrit;         /* RAM write mode entered (window panels) */
    MemoryRegion cs4;   /* the Pirelli panel, memory mapped on CS4 */
    bool debug;

    /* C139 LCD */
    uint16_t ram[LCD_MAX * LCD_MAX];
    int xs, xe, ys, ye, cx, cy;
    int cmd;            /* command waiting for its parameter, -1 otherwise */
    int pix_hi;         /* high byte of the current pixel, -1 otherwise */
    bool dirty, redraw;
    QEMUTimer *flush;
    QemuConsole *con;
    int shm_fd;
    uint32_t seq;
    char *shm_path;
};

static void c139_export(CalypsoUwireState *s)
{
    static uint8_t buf[SHM_HDR + LCD_MAX * LCD_MAX * 2];
    int i, n = s->w * s->h;

    if (s->shm_fd < 0) {
        return;
    }
    s->seq++;
    memset(buf, 0, SHM_HDR);
    memcpy(buf, "C139LCD", 8);
    buf[8] = s->w; buf[9] = 0;
    buf[10] = s->h; buf[11] = 0;
    buf[12] = 2; buf[13] = 0;               /* bytes per pixel */
    buf[14] = 0;
    buf[16] = s->seq & 0xff; buf[17] = (s->seq >> 8) & 0xff;
    buf[18] = (s->seq >> 16) & 0xff; buf[19] = (s->seq >> 24) & 0xff;
    for (i = 0; i < n; i++) {
        buf[SHM_HDR + 2 * i] = s->ram[i] & 0xff;
        buf[SHM_HDR + 2 * i + 1] = s->ram[i] >> 8;
    }
    if (pwrite(s->shm_fd, buf, SHM_HDR + 2 * n, 0) != (ssize_t)(SHM_HDR + 2 * n)) {
        fprintf(stderr, "[c139lcd] writing %s: %s\n", s->shm_path, strerror(errno));
    }
}

static void c139_flush_cb(void *opaque)
{
    CalypsoUwireState *s = opaque;

    if (s->dirty) {
        s->dirty = false;
        c139_export(s);
    }
    timer_mod(s->flush, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + FLUSH_MS);
}

static void c139_word(CalypsoUwireState *s, uint16_t w)
{
    uint8_t d = w & 0xff;

    if (!(w & 0x100)) {                     /* command */
        s->cmd = d;
        s->pix_hi = -1;
        return;
    }
    if (s->cmd >= 0) {                      /* command parameter */
        switch (s->cmd) {
        case 0x10: s->xs = d; break;
        case 0x11: s->ys = d; break;
        case 0x12: s->xe = d; break;
        case 0x13: s->ye = d; break;
        case 0x14: s->cx = d; break;
        case 0x15: s->cy = d; break;
        default: break;
        }
        if (s->debug) {
            fprintf(stderr, "[c139lcd] cmd 0x%02x <- 0x%02x\n", s->cmd, d);
        }
        s->cmd = -1;
        return;
    }
    if (s->pix_hi < 0) {                    /* high byte of the pixel */
        s->pix_hi = d;
        return;
    }
    if (s->cx < s->w && s->cy < s->h) {
        s->ram[s->cy * s->w + s->cx] = (s->pix_hi << 8) | d;
        s->dirty = s->redraw = true;
    }
    s->pix_hi = -1;
    s->cx++;
    if (s->cx > s->xe) {
        s->cx = s->xs;
        s->cy++;
        if (s->cy > s->ye) {
            s->cy = s->ys;
        }
    }
}

/* one pixel into the window (xs..xe, ys..ye), cursor advanced */
static void fenetre_pixel(CalypsoUwireState *s, uint16_t px, int dx)
{
    int x = s->cx - dx;

    if (x >= 0 && x < s->w && s->cy >= 0 && s->cy < s->h) {
        s->ram[s->cy * s->w + x] = px;
        s->dirty = s->redraw = true;
    }
    if (++s->cx > s->xe) {
        s->cx = s->xs;
        if (++s->cy > s->ye) {
            s->cy = s->ys;
        }
    }
}

static inline uint16_t rgb332_to_565(uint8_t p)
{
    uint16_t r = (p >> 5) & 7, g = (p >> 2) & 7, b = p & 3;
    return ((r << 2 | r >> 1) << 11) | ((g << 3 | g) << 5) | (b << 3 | b << 1 | b >> 1);
}

/* a window command (column or page) takes two parameters: first and last */
static void fenetre_param(CalypsoUwireState *s, bool colonne, uint8_t d)
{
    if (colonne) {
        if (s->np == 0) { s->xs = d; } else if (s->np == 1) { s->xe = d; s->cx = s->xs; }
    } else {
        if (s->np == 0) { s->ys = d; } else if (s->np == 1) { s->ye = d; s->cy = s->ys; }
    }
    s->np++;
}

/* SSD1963 (J100i) and SSD1783 (C155): 9-bit uWire words, bit 8 = data */
static void ssd_word(CalypsoUwireState *s, uint16_t w)
{
    bool j100 = s->lcd_type == LCD_SSD1963;
    int c_col = j100 ? 0x2a : 0x15, c_page = j100 ? 0x2b : 0x75, c_ram = j100 ? 0x2c : 0x5c;
    uint8_t d = w & 0xff;

    if (!(w & 0x100)) {                     /* command */
        s->cmd = d;
        s->np = 0;
        s->ecrit = d == c_ram;
        if (s->ecrit) {
            s->cx = s->xs;
            s->cy = s->ys;
        }
        return;
    }
    if (s->ecrit) {
        if (!j100) {
            d = (d & 0x5f) | (d & 0x80) >> 2 | (d & 0x20) << 2;     /* fb_ssd1783.c fix_rrr, undone */
        }
        fenetre_pixel(s, rgb332_to_565(d), 0);
    } else if (s->cmd == c_col) {
        fenetre_param(s, true, d);
    } else if (s->cmd == c_page) {
        fenetre_param(s, false, d);
    } else if (s->debug) {
        fprintf(stderr, "[lcd] cmd 0x%02x <- 0x%02x\n", s->cmd, d);
    }
}

/* S6B33B1X (Pirelli DP-L10) on CS4: commands AND their parameters at +0, pixels at +2.
 * Nothing tells a command from a parameter on the bus, so the number of parameters of
 * each command (S6B33B1X datasheet, the ones fb_s6b33b1x.c sends) is counted. */
static int s6b_params(uint8_t c)
{
    switch (c) {
    case 0x42: case 0x43: return 2;
    case 0x2c: case 0x2d: case 0x50: case 0x51: case 0x00: return 0;
    default: return 1;
    }
}

static void cs4_write(void *opaque, hwaddr off, uint64_t value, unsigned size)
{
    CalypsoUwireState *s = opaque;

    bool k2 = s->lcd_type == LCD_K2XX;

    if (off >= 4) {                         /* K2xx: the CL761 registers */
        return;
    }
    if (off >= 2 && k2) {                   /* each pixel twice; RRR BB GGG -> RGB332 */
        uint8_t d = value;
        if ((s->ecrit = !s->ecrit)) {
            return;
        }
        fenetre_pixel(s, rgb332_to_565((d & 0xe0) | (d & 7) << 2 | ((d >> 3) & 3)), 0);
        return;
    }
    if (off >= 2) {                         /* display RAM, RGB565; 4 invisible columns */
        fenetre_pixel(s, (uint16_t)value, 4);
        return;
    }
    s->ecrit = false;
    if (s->cmd >= 0 && s->np < s6b_params(s->cmd)) {
        if (s->cmd == 0x42 || s->cmd == 0x43) {
            fenetre_param(s, (s->cmd == 0x42) != k2, value & 0xff);
        } else {
            s->np++;
        }
        return;
    }
    s->cmd = value & 0xff;
    s->np = 0;
}

static uint64_t cs4_read(void *opaque, hwaddr off, unsigned size)
{
    return 0;
}

static const MemoryRegionOps cs4_ops = {
    .read = cs4_read,
    .write = cs4_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 4 },
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};

static uint64_t uwire_read(void *opaque, hwaddr offset, unsigned size)
{
    CalypsoUwireState *s = opaque;

    switch (offset) {
    case UW_TDR: return 0;                  /* RDR: nothing to read */
    case UW_CSR: return s->csr & ~(CSR_START | CSR_CSRB);
    case UW_SR1: return s->sr1;
    case UW_SR2: return s->sr2;
    case UW_SR3: return s->sr3;
    default: return 0;
    }
}

static void uwire_write(void *opaque, hwaddr offset, uint64_t value, unsigned size)
{
    CalypsoUwireState *s = opaque;
    uint16_t v = value;

    switch (offset) {
    case UW_TDR:
        s->tdr = v;
        break;
    case UW_CSR:
        s->csr = v;
        if (v & CSR_START) {
            int nbits = (v >> 5) & 0x1f;
            int cs = (v >> 10) & 3;
            uint16_t word;

            if (nbits == 0) {
                nbits = 16;
            }
            word = (s->tdr >> (16 - nbits)) & ((1u << nbits) - 1);
            if (cs == 0 && s->lcd_type == LCD_C139) {
                c139_word(s, word);
            } else if (cs == 0 && (s->lcd_type == LCD_SSD1963 || s->lcd_type == LCD_SSD1783)) {
                ssd_word(s, word);
            } else if (s->debug) {
                fprintf(stderr, "[uwire] CS%d <- 0x%03x (%d bits)\n", cs, word, nbits);
            }
            s->csr &= ~CSR_START;
        }
        break;
    case UW_SR1: s->sr1 = v; break;
    case UW_SR2: s->sr2 = v; break;
    case UW_SR3: s->sr3 = v; break;
    default: break;
    }
}

static const MemoryRegionOps uwire_ops = {
    .read = uwire_read,
    .write = uwire_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl = { .min_access_size = 2, .max_access_size = 2 },
};

static inline uint32_t rgb565_to_xrgb(uint16_t p)
{
    uint32_t r = (p >> 11) & 0x1f, g = (p >> 5) & 0x3f, b = p & 0x1f;
    return 0xff000000u | ((r << 3 | r >> 2) << 16) | ((g << 2 | g >> 4) << 8) | (b << 3 | b >> 2);
}

static void c139_update_display(void *opaque)
{
    CalypsoUwireState *s = opaque;
    DisplaySurface *surface = qemu_console_surface(s->con);
    int x, y, k, stride;
    uint8_t *base;

    if (!s->redraw || surface_bits_per_pixel(surface) != 32) {
        return;
    }
    base = surface_data(surface);
    stride = surface_stride(surface);
    for (y = 0; y < s->h; y++) {
        uint32_t *row = (uint32_t *)(base + (size_t)y * MAGNIFY * stride);
        for (x = 0; x < s->w; x++) {
            uint32_t c = rgb565_to_xrgb(s->ram[y * s->w + x]);
            for (k = 0; k < MAGNIFY; k++) {
                row[x * MAGNIFY + k] = c;
            }
        }
        for (k = 1; k < MAGNIFY; k++) {
            memcpy(base + ((size_t)y * MAGNIFY + k) * stride, row, s->w * MAGNIFY * 4);
        }
    }
    s->redraw = false;
    dpy_gfx_update(s->con, 0, 0, s->w * MAGNIFY, s->h * MAGNIFY);
}

static void c139_invalidate_display(void *opaque)
{
    CalypsoUwireState *s = opaque;
    s->redraw = true;
}

static const GraphicHwOps c139_gfx_ops = {
    .invalidate = c139_invalidate_display,
    .gfx_update = c139_update_display,
};

static void uwire_realize(DeviceState *dev, Error **errp)
{
    CalypsoUwireState *s = CALYPSO_UWIRE(dev);
    const char *env;

    s->cmd = -1;
    s->pix_hi = -1;
    if (s->lcd_enabled && !s->lcd_type) {
        s->lcd_type = LCD_C139;             /* the former boolean property */
    }
    s->w = s->lcd_type >= LCD_S6B33B1X ? 128 : s->lcd_type == LCD_SSD1783 ? 98 : LCD_W;
    s->h = s->lcd_type >= LCD_S6B33B1X ? 128 : s->lcd_type == LCD_SSD1783 ? 67 : LCD_H;
    s->xe = s->w - 1;
    s->ye = s->h - 1;
    s->shm_fd = -1;
    s->debug = (env = getenv("CALYPSO_LCD_DEBUG")) && *env && strcmp(env, "0");
    memory_region_init_io(&s->iomem, OBJECT(dev), &uwire_ops, s, "calypso.uwire", 0x10);
    sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->iomem);
    if (!s->lcd_type) {
        return;
    }
    if (s->lcd_type == LCD_S6B33B1X) {
        memory_region_init_io(&s->cs4, OBJECT(dev), &cs4_ops, s, "calypso.cs4-lcd", 4);
        memory_region_add_subregion(get_system_memory(), 0x02800000, &s->cs4);
    } else if (s->lcd_type == LCD_K2XX) {
        memory_region_init_io(&s->cs4, OBJECT(dev), &cs4_ops, s, "calypso.cs3-lcd", 8);
        memory_region_add_subregion(get_system_memory(), 0x02000000, &s->cs4);
    }
    env = getenv("CALYPSO_LCD_SHM");
    s->shm_path = g_strdup(env && *env ? env : SHM_DEFAULT);
    if (strcmp(s->shm_path, "none")) {
        s->shm_fd = open(s->shm_path, O_RDWR | O_CREAT | O_TRUNC, 0666);
        if (s->shm_fd < 0) {
            fprintf(stderr, "[c139lcd] %s: %s (no shared image)\n",
                    s->shm_path, strerror(errno));
        } else {
            fchmod(s->shm_fd, 0666);
            if (ftruncate(s->shm_fd, SHM_HDR + s->w * s->h * 2) < 0) {
                fprintf(stderr, "[c139lcd] ftruncate %s : %s\n", s->shm_path, strerror(errno));
            }
            c139_export(s);
            static const char *const noms[] = { "", "C139 / TD014 (uWire CS0)", "SSD1963, J100i (uWire CS0)",
                                                "SSD1783, C155 (uWire CS0)", "S6B33B1X, Pirelli DP-L10 (CS4)",
                                                "K2xx, Sony Ericsson K200i/K220i (CS3)" };
            fprintf(stderr, "[c139lcd] %s %dx%d colour screen: shared image %s\n",
                    noms[s->lcd_type <= LCD_K2XX ? s->lcd_type : 0], s->w, s->h, s->shm_path);
        }
    }
    s->flush = timer_new_ms(QEMU_CLOCK_REALTIME, c139_flush_cb, s);
    timer_mod(s->flush, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + FLUSH_MS);
    s->con = graphic_console_init(dev, 0, &c139_gfx_ops, s);
    qemu_console_resize(s->con, s->w * MAGNIFY, s->h * MAGNIFY);
}

static Property uwire_properties[] = {
    DEFINE_PROP_BOOL("c139-lcd", CalypsoUwireState, lcd_enabled, false),
    DEFINE_PROP_UINT32("lcd-type", CalypsoUwireState, lcd_type, 0),
    DEFINE_PROP_END_OF_LIST(),
};

static void uwire_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = uwire_realize;
    dc->desc = "Calypso uWire + Motorola C139 96x64 colour LCD";
    device_class_set_props(dc, uwire_properties);
}

static const TypeInfo uwire_info = {
    .name          = TYPE_CALYPSO_UWIRE,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(CalypsoUwireState),
    .class_init    = uwire_class_init,
};

static void uwire_register_types(void)
{
    type_register_static(&uwire_info);
}

type_init(uwire_register_types)
