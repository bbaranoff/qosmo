/* SPDX-License-Identifier: GPL-2.0-or-later */

#include "qemu/osdep.h"
#include "hw/sysbus.h"
#include "hw/irq.h"
#include "chardev/char-fe.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"
#include "hw/core/cpu.h"
#include "hw/qdev-properties.h"
#include "hw/qdev-properties-system.h"
#include "hw/arm/calypso/calypso_uart.h"
#include "hw/arm/calypso/calypso_trx.h"
#include "hw/arm/calypso/calypso_l1_ops.h"

#define REG_RBR_THR   0x00
#define REG_IER       0x01
#define REG_IIR_FCR   0x02
#define REG_LCR       0x03
#define REG_MCR       0x04
#define REG_LSR       0x05
#define REG_MSR       0x06
#define REG_SPR       0x07
#define REG_MDR1      0x08
#define REG_SCR       0x10
#define REG_SSR       0x11

#define IER_RX_DATA   (1 << 0)
#define IER_TX_EMPTY  (1 << 1)
#define IER_RX_LINE   (1 << 2)

#define IIR_NO_INT    0x01
#define IIR_RX_LINE   0x06
#define IIR_RX_DATA   0x04
#define IIR_TX_EMPTY  0x02

#define LCR_DLAB      (1 << 7)
#define LCR_CONF_BF   0xBF

#define LSR_DR        (1 << 0)
#define LSR_OE        (1 << 1)
#define LSR_THRE      (1 << 5)
#define LSR_TEMT      (1 << 6)

#define MSR_CTS       (1 << 4)
#define MSR_DSR       (1 << 5)
#define MSR_DCD       (1 << 7)

#define FCR_FIFO_EN   (1 << 0)
#define FCR_RX_RESET  (1 << 1)
#define FCR_TX_RESET  (1 << 2)

#define SSR_TX_FIFO_FULL  (1 << 0)

static void fifo_reset(CalypsoUARTState *s)
{
    s->rx_head = 0;
    s->rx_tail = 0;
    s->rx_count = 0;
}

static void fifo_push(CalypsoUARTState *s, uint8_t data)
{
    if (s->rx_count >= CALYPSO_UART_RX_FIFO_SIZE) {
        s->lsr |= LSR_OE;
        fprintf(stderr,
                "[UART:%s] RX FIFO OVERFLOW drop=0x%02x count=%u size=%u\n",
                s->label ? s->label : "?",
                data,
                (unsigned)s->rx_count,
                (unsigned)CALYPSO_UART_RX_FIFO_SIZE);
        return;
    }

    s->rx_fifo[s->rx_head] = data;
    s->rx_head = (s->rx_head + 1) % CALYPSO_UART_RX_FIFO_SIZE;
    s->rx_count++;
}

static uint8_t fifo_pop(CalypsoUARTState *s)
{
    uint8_t data = 0;

    if (s->rx_count == 0) {
        return 0;
    }

    data = s->rx_fifo[s->rx_tail];
    s->rx_tail = (s->rx_tail + 1) % CALYPSO_UART_RX_FIFO_SIZE;
    s->rx_count--;

    return data;
}

static void calypso_uart_update_irq(CalypsoUARTState *s)
{
    uint8_t iir = IIR_NO_INT;
    bool want = false;

    if ((s->ier & IER_RX_LINE) && (s->lsr & LSR_OE)) {
        iir = IIR_RX_LINE;
        want = true;
    } else if ((s->ier & IER_RX_DATA) && (s->lsr & LSR_DR)) {
        iir = IIR_RX_DATA;
        want = true;
    } else if ((s->ier & IER_TX_EMPTY) && s->thr_empty_pending) {
        iir = IIR_TX_EMPTY;
        want = true;
    }
    /* RX wake-up (TI UART driver, serialswitch_core.c): in sleep the firmware
     * clears ERBI and arms SCR[4]; on the first RX activity the UART raises the
     * interrupt with SSR[1] (RX_CTS_WAKE_UP_STS), the firmware disarms it (SCR[4])
     * and re-enables reception. */
    if (s->wakeup_pending && (s->scr & 0x10)) {
        want = true;
    }

    s->iir = iir;

    qemu_irq_lower(s->irq);
    if (want) {
        qemu_irq_raise(s->irq);
    }
}

void calypso_uart_kick_rx(CalypsoUARTState *s)
{
    if (s->rx_count > 0 && (s->lsr & LSR_DR)) {

        qemu_irq_lower(s->irq);
        calypso_uart_update_irq(s);
    }
}

void calypso_uart_poll_backend(CalypsoUARTState *s)
{
    qemu_chr_fe_accept_input(&s->chr);
}

void calypso_uart_kick_tx(CalypsoUARTState *s)
{

    calypso_uart_update_irq(s);
}

static bool uart_debug(void)
{
    static int d = -1;
    if (d < 0) { const char *e = getenv("CALYPSO_UART_DEBUG"); d = (e && *e && strcmp(e, "0")) ? 1 : 0; }
    return d;
}

void calypso_uart_inject_raw(CalypsoUARTState *s, const uint8_t *buf, int len)
{
    if (!s) return;
    if (uart_debug()) {
        fprintf(stderr, "[uart %s] rx %d octets (ier=0x%02x lsr=0x%02x lcr=0x%02x mdr1=0x%02x fifo=%d) :",
                s->label ? s->label : "?", len, s->ier, s->lsr, s->lcr, s->mdr1, s->rx_count);
        for (int i = 0; i < len && i < 16; i++) fprintf(stderr, " %02x", buf[i]);
        fprintf(stderr, "\n");
    }
    for (int i = 0; i < len; i++) {
        fifo_push(s, buf[i]);
    }
    if (s->rx_count > 0) {
        s->lsr |= LSR_DR;
        if (s->scr & 0x10) {
            s->wakeup_pending = true;
        }
        calypso_uart_update_irq(s);
    }
}

void calypso_uart_force_init(CalypsoUARTState *s)
{

    if (s->mdr1 != 0x00) {
        s->mdr1 = 0x00;
        s->scr = 0x01;
    }
    s->ier = 0x03;
    calypso_uart_update_irq(s);
}

#define UART_RX_POLL_NS  (10 * 1000 * 1000)

static void calypso_uart_rx_poll(void *opaque)
{
    CalypsoUARTState *s = (CalypsoUARTState *)opaque;

    qemu_chr_fe_accept_input(&s->chr);

    timer_mod(s->rx_poll_timer,
              qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + 5);
}

typedef enum {
    ROM_IDLE,
    ROM_AFTER_3C,
    ROM_BLOCK_DATA,
    ROM_CHK_DATA,
    ROM_BR_DATA,
    ROM_PASSTHROUGH,
} RomloadState;

static struct {
    RomloadState state;
    int          needed;
    uint16_t     payload_size;
} romload = {
    .state = ROM_IDLE,
    .payload_size = 1024,
};

/* Real firmware in flash (FreeCalypso Magnetite, calypso_mb.c without
 * -kernel): no romload, the stub must not swallow anything, so that fc-fsio /
 * fc-shell (ETM through rvinterf) get through instead of ROM_IDLE eating it. */
void calypso_uart_romload_passthrough(void)
{
    romload.state = ROM_PASSTHROUGH;
}

static bool romload_stub_eat(CalypsoUARTState *s, uint8_t b)
{
    if (romload.state == ROM_PASSTHROUGH) {
        return false;
    }

    switch (romload.state) {
    case ROM_IDLE:
        if (b == 0x3c) {
            romload.state = ROM_AFTER_3C;
        }

        return true;

    case ROM_AFTER_3C: {
        if (b == 0x69) {

            uint8_t ack[6] = {
                0x3e, 0x69,
                0x3e, 0x70,
                (uint8_t)((romload.payload_size + 10) & 0xFF),
                (uint8_t)(((romload.payload_size + 10) >> 8) & 0xFF),
            };
            qemu_chr_fe_write_all(&s->chr, ack, sizeof(ack));
            romload.state = ROM_IDLE;
        } else if (b == 0x77) {

            romload.state  = ROM_BLOCK_DATA;
            romload.needed = 8 + romload.payload_size;
        } else if (b == 0x63) {
            romload.state  = ROM_CHK_DATA;
            romload.needed = 1;
        } else if (b == 0x62) {
            romload.state  = ROM_BR_DATA;
            romload.needed = 4;
        } else {

            romload.state = ROM_IDLE;
        }
        return true;
    }

    case ROM_BLOCK_DATA:
        if (--romload.needed == 0) {
            uint8_t ack[2] = { 0x3e, 0x77 };
            qemu_chr_fe_write_all(&s->chr, ack, sizeof(ack));
            romload.state = ROM_IDLE;
        }
        return true;

    case ROM_CHK_DATA:
        if (--romload.needed == 0) {

            uint8_t ack[3] = { 0x3e, 0x63, b };
            qemu_chr_fe_write_all(&s->chr, ack, sizeof(ack));
            romload.state = ROM_IDLE;
        }
        return true;

    case ROM_BR_DATA:
        if (--romload.needed == 0) {
            uint8_t ack[2] = { 0x3e, 0x62 };
            qemu_chr_fe_write_all(&s->chr, ack, sizeof(ack));
            romload.state = ROM_PASSTHROUGH;
        }
        return true;

    case ROM_PASSTHROUGH:
        return false;
    }
    return false;
}

int calypso_uart_can_receive(void *opaque)
{
    CalypsoUARTState *s = (CalypsoUARTState *)opaque;
    return CALYPSO_UART_RX_FIFO_SIZE - s->rx_count;
}

void calypso_uart_receive(void *opaque, const uint8_t *buf, int size)
{
    CalypsoUARTState *s = (CalypsoUARTState *)opaque;

    if (s->label && !strcmp(s->label, "irda")) {
        for (int i = 0; i < size; i++)
            fifo_push(s, buf[i]);
        if (s->rx_count > 0)
            s->lsr |= LSR_DR;
        calypso_uart_update_irq(s);
        return;
    }

    if (s->label && !strcmp(s->label, "modem")) {
        uint8_t passthrough[CALYPSO_UART_RX_FIFO_SIZE];
        int     pt_len = 0;
        for (int i = 0; i < size; i++) {
            if (!romload_stub_eat(s, buf[i])) {
                passthrough[pt_len++] = buf[i];
            }
        }
        if (pt_len > 0) {
            calypso_uart_inject_raw(s, passthrough, pt_len);
        }

        qemu_chr_fe_accept_input(&s->chr);
        return;
    }

    calypso_uart_inject_raw(s, buf, size);

    if (s->rx_count > 0) {
        s->lsr |= LSR_DR;
    }

    calypso_uart_update_irq(s);
}

static uint64_t calypso_uart_read(void *opaque, hwaddr offset, unsigned size)
{
    CalypsoUARTState *s = CALYPSO_UART(opaque);
    uint64_t val = 0;

    switch (offset) {
    case REG_RBR_THR:
        if (s->lcr & LCR_DLAB) {
            val = s->dll;
        } else {

            val = fifo_pop(s);

            if (s->rx_count > 0) {
                s->lsr |= LSR_DR;
            } else {
                s->lsr &= ~LSR_DR;
            }

            calypso_uart_update_irq(s);
        }
        break;

    case REG_IER:
        if (s->lcr & LCR_DLAB) {
            val = s->dlh;
        } else {
            val = s->ier;
        }
        break;

    case REG_IIR_FCR:
        if (s->lcr == LCR_CONF_BF) {
            val = s->efr;
        } else {
            val = s->iir;
            if ((s->iir & 0x0F) == IIR_TX_EMPTY) {

                s->tx_empty_reads++;
                if (s->tx_empty_reads >= 2) {
                    s->thr_empty_pending = false;
                    s->tx_empty_reads = 0;
                    calypso_uart_update_irq(s);
                }
            }
        }
        break;

    case REG_LCR:
        val = s->lcr;
        break;

    case REG_MCR:
        if (s->lcr == LCR_CONF_BF) {
            val = s->xon1;
        } else {
            val = s->mcr;
        }
        break;

    case REG_LSR:
        if (s->lcr == LCR_CONF_BF) {
            val = s->xon2;
        } else {
            val = s->lsr;
            s->lsr &= ~LSR_OE;
        }
        break;

    case REG_MSR:
        if (s->lcr == LCR_CONF_BF) {
            val = s->xoff1;
        } else {
            val = MSR_CTS | MSR_DSR | MSR_DCD;
        }
        break;

    case REG_SPR:
        if (s->lcr == LCR_CONF_BF) {
            val = s->xoff2;
        } else {
            val = s->spr;
        }
        break;

    case REG_MDR1:
        val = s->mdr1;
        break;

    case REG_SCR:
        val = s->scr;
        break;

    case REG_SSR:
        val = s->ssr & ~SSR_TX_FIFO_FULL;
        if (s->wakeup_pending && (s->scr & 0x10)) {
            val |= 0x02;                       /* RX_CTS_WAKE_UP_STS */
        }
        break;

    default:
        break;
    }

    return val;
}

/* TX TOWARDS THE HOST WITHOUT LOSS AND WITHOUT STALLING THE vCPU.
 * [2026-12-03] qemu_chr_fe_write() alone dropped the byte when the pty was full (osmocon reading slower
 * than the firmware prints; compal_dsp_dump's 650 kB came out garbled). qemu_chr_fe_write_all() fixed
 * that but blocks the vCPU, with the BQL, until the reader catches up: measured on the bench
 * (bpftrace on calypso_uart_write, 2026-12-10) 51 bytes = 7.55 ms at the FB/SB resync that ends a call,
 * where the firmware prints from l1_sync -> QEMU frame of 8.16 ms, TICK to the DSP late by 3.5 ms.
 * Now, like hw/char/serial.c: the byte goes straight out while nothing is queued; when the backend
 * refuses it, it is queued in order in a 1 MiB ring that a G_IO_OUT watch of the main loop drains as
 * the reader catches up. Ring full (a reader stalled for 1 MiB): back to the blocking write, so no
 * byte is ever lost. */
#define UART_TX_ANNEAU (1u << 20)

static gboolean uart_tx_vider(void *do_not_use, GIOCondition cond, void *opaque);

static void uart_tx_armer(CalypsoUARTState *s)
{
    if (!s->tx_veille && s->tx_n) {
        s->tx_veille = qemu_chr_fe_add_watch(&s->chr, G_IO_OUT | G_IO_HUP, uart_tx_vider, s);
        if (!s->tx_veille) {                 /* backend without watch support: flush the hard way */
            while (s->tx_n) {
                uint32_t bloc = MIN(s->tx_n, UART_TX_ANNEAU - s->tx_tete);
                (void)qemu_chr_fe_write_all(&s->chr, s->tx_buf + s->tx_tete, bloc);
                s->tx_tete = (s->tx_tete + bloc) % UART_TX_ANNEAU; s->tx_n -= bloc;
            }
        }
    }
}

static gboolean uart_tx_vider(void *do_not_use, GIOCondition cond, void *opaque)
{
    CalypsoUARTState *s = opaque;
    s->tx_veille = 0;
    while (s->tx_n) {
        uint32_t bloc = MIN(s->tx_n, UART_TX_ANNEAU - s->tx_tete);
        int rc = qemu_chr_fe_write(&s->chr, s->tx_buf + s->tx_tete, bloc);
        if (rc <= 0) break;
        s->tx_tete = (s->tx_tete + rc) % UART_TX_ANNEAU; s->tx_n -= rc;
    }
    uart_tx_armer(s);
    return G_SOURCE_REMOVE;
}

static void uart_tx_octet(CalypsoUARTState *s, uint8_t ch)
{
    if (!s->tx_n && qemu_chr_fe_write(&s->chr, &ch, 1) == 1) {
        return;
    }
    if (!s->tx_buf) s->tx_buf = g_malloc(UART_TX_ANNEAU);
    if (s->tx_n == UART_TX_ANNEAU) {         /* ring full: drain it blocking, in order */
        while (s->tx_n) {
            uint32_t bloc = MIN(s->tx_n, UART_TX_ANNEAU - s->tx_tete);
            (void)qemu_chr_fe_write_all(&s->chr, s->tx_buf + s->tx_tete, bloc);
            s->tx_tete = (s->tx_tete + bloc) % UART_TX_ANNEAU; s->tx_n -= bloc;
        }
    }
    s->tx_buf[(s->tx_tete + s->tx_n) % UART_TX_ANNEAU] = ch;
    s->tx_n++;
    uart_tx_armer(s);
}

static void calypso_uart_write(void *opaque, hwaddr offset,
                               uint64_t value, unsigned size)
{
    CalypsoUARTState *s = CALYPSO_UART(opaque);

    switch (offset) {
    case REG_RBR_THR:
        if (s->lcr & LCR_DLAB) {
            s->dll = value;
        } else {
            uint8_t ch = (uint8_t)value;



            /* No byte lost on the host side, and no vCPU stalled on it either: see uart_tx_octet.
             * CALYPSO_UART_TX_BLOQUANT=0 restores the plain non-blocking write (drops when full). */
            {
                static int bloquant = -1;
                if (bloquant < 0) { const char *e = getenv("CALYPSO_UART_TX_BLOQUANT"); bloquant = (e && *e == '0') ? 0 : 1; }
                if (bloquant) uart_tx_octet(s, ch);
                else          (void)qemu_chr_fe_write(&s->chr, &ch, 1);
            }

            if (s->label && !strcmp(s->label, "modem")) {
                calypso_l1_do_uart_tx_byte(ch);
            }

            s->lsr |= LSR_THRE | LSR_TEMT;
            s->thr_empty_pending = true;
            s->tx_empty_reads = 0;
            calypso_uart_update_irq(s);
        }
        break;

    case REG_IER:
        if (s->lcr & LCR_DLAB) {
            s->dlh = value;
        } else {
            uint8_t old = s->ier;
            if (uart_debug()) {
                fprintf(stderr, "[uart %s] IER <- 0x%02x (scr=0x%02x fifo=%d)\n", s->label ? s->label : "?",
                        (unsigned)value, s->scr, s->rx_count);
            }
            s->ier = value & 0x0F;


            if (!(old & IER_TX_EMPTY) &&
                (s->ier & IER_TX_EMPTY) &&
                (s->lsr & LSR_THRE)) {
                s->thr_empty_pending = true;
            }

            calypso_uart_update_irq(s);
        }
        break;

    case REG_IIR_FCR:
        if (s->lcr == LCR_CONF_BF) {
            s->efr = value;
        } else {
            s->fcr = value;

            if (value & FCR_RX_RESET) {
                fifo_reset(s);
                s->lsr &= ~LSR_DR;
            }

            if (value & FCR_TX_RESET) {
                s->thr_empty_pending = false;
                s->lsr |= LSR_THRE | LSR_TEMT;
            }

            calypso_uart_update_irq(s);
        }
        break;

    case REG_LCR:
        s->lcr = value;
        break;

    case REG_MCR:
        if (s->lcr == LCR_CONF_BF) {
            s->xon1 = value;
        } else {
            s->mcr = value;
        }
        break;

    case REG_LSR:
        if (s->lcr == LCR_CONF_BF) {
            s->xon2 = value;
        }
        break;

    case REG_MSR:
        if (s->lcr == LCR_CONF_BF) {
            s->xoff1 = value;
        }
        break;

    case REG_SPR:
        if (s->lcr == LCR_CONF_BF) {
            s->xoff2 = value;
        } else {
            s->spr = value;
        }
        break;

    case REG_MDR1:
        s->mdr1 = value;
        break;

    case REG_SCR:
        if (uart_debug()) {
            fprintf(stderr, "[uart %s] SCR <- 0x%02x (ier=0x%02x fifo=%d)\n", s->label ? s->label : "?",
                    (unsigned)value, s->ier, s->rx_count);
        }
        s->scr = value;
        if (!(value & 0x10)) {
            s->wakeup_pending = false;         /* DISABLE_WAKE_UP_INTERRUPT */
        }
        calypso_uart_update_irq(s);
        break;

    case REG_SSR:
        s->ssr = value;
        break;

    default:
        break;
    }
}

static const MemoryRegionOps calypso_uart_ops = {
    .read = calypso_uart_read,
    .write = calypso_uart_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .impl = { .min_access_size = 1, .max_access_size = 1 },
    .valid = { .min_access_size = 1, .max_access_size = 1 },
};

static void calypso_uart_realize(DeviceState *dev, Error **errp)
{
    CalypsoUARTState *s = CALYPSO_UART(dev);
    bool connected;

    memory_region_init_io(&s->iomem, OBJECT(dev), &calypso_uart_ops, s,
                          "calypso-uart", 0x100);
    sysbus_init_mmio(SYS_BUS_DEVICE(dev), &s->iomem);
    sysbus_init_irq(SYS_BUS_DEVICE(dev), &s->irq);

    connected = qemu_chr_fe_backend_connected(&s->chr);


    if (connected) {
        qemu_chr_fe_set_handlers(&s->chr,
                                 calypso_uart_can_receive,
                                 calypso_uart_receive,
                                 NULL, NULL,
                                 s,
                                 NULL, true);

        s->rx_poll_timer = timer_new_ms(QEMU_CLOCK_REALTIME,
                                        calypso_uart_rx_poll, s);
        timer_mod(s->rx_poll_timer,
                  qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + 10);
    }

}

static void calypso_uart_reset_state(DeviceState *dev)
{
    CalypsoUARTState *s = CALYPSO_UART(dev);

    s->ier = 0;
    s->iir = IIR_NO_INT;
    s->fcr = 0;
    s->lcr = 0;
    s->mcr = 0;
    s->lsr = LSR_THRE | LSR_TEMT;
    s->msr = MSR_CTS | MSR_DSR | MSR_DCD;
    s->spr = 0;
    s->dll = 0;
    s->dlh = 0;
    s->mdr1 = 0;

    s->efr = 0;
    s->xon1 = 0;
    s->xon2 = 0;
    s->xoff1 = 0;
    s->xoff2 = 0;
    s->scr = 0;
    s->ssr = 0;

    s->thr_empty_pending = false;

    fifo_reset(s);
}

static Property calypso_uart_properties[] = {
    DEFINE_PROP_CHR("chardev", CalypsoUARTState, chr),
    DEFINE_PROP_STRING("label", CalypsoUARTState, label),
    DEFINE_PROP_END_OF_LIST(),
};

static void calypso_uart_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = calypso_uart_realize;
    device_class_set_legacy_reset(dc, calypso_uart_reset_state);
    dc->desc = "Calypso UART";
    device_class_set_props(dc, calypso_uart_properties);
}

static const TypeInfo calypso_uart_info = {
    .name          = TYPE_CALYPSO_UART,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(CalypsoUARTState),
    .class_init    = calypso_uart_class_init,
};

static void calypso_uart_register_types(void)
{
    type_register_static(&calypso_uart_info);
}

type_init(calypso_uart_register_types)
