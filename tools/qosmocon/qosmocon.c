/* qosmocon - osmocon for qosmo: the QEMU Calypso and its loader, one program.
 *
 * [2026-12-04] Built by qosmo's ninja (tools/qosmocon/meson.build) from
 * osmocom-bb's osmocon (src/host/osmocon/osmocon.c, with the bench's Kc filter
 * on L1CTL_CRYPTO_REQ), tpu_debug.c and sercomm.c. Same options as osmocon.
 *
 * Without -p, qosmocon starts qemu-system-arm itself (machine calypso, two
 * serial ptys), finds the modem pty in QEMU's output and loads the firmware
 * on it, as osmocon -p would. QEMU lives as long as qosmocon: one stops the
 * other. CALYPSO_DSP_EXTERN (the socket of dspcon, c54x_exe) and the other
 * CALYPSO_* variables reach QEMU through the environment.
 *
 *   qosmocon [osmocon options] [-Q qemu] [-k elf] [-L log] [-P pid] [-o pty] firmware.bin [-- qemu args]
 *   qosmocon -n [-Q qemu] [-L log] [-P pid] [-o pty] -- qemu args     QEMU only (flash firmware)
 *   qosmocon -p /dev/pts/N ... firmware.bin                         plain osmocon
 *
 * [2026-12-06] -D SOCKET|none: the DSP (dspcon) is taken HOT by QEMU (CALYPSO_DSP_EXTERN,
 * hw/arm/calypso/calypso_trx.c pont_watch): started before or after qosmocon, it may leave
 * and come back; each time the firmware reboots so that it boots that DSP (or none).
 *
 * [2026-12-05] -N n (default 1): n more L1CTL sockets like -s, on the same
 * DLCI 5, named after -s: /tmp/osmocom_l2_1 .. /tmp/osmocom_l2_n. The firmware's
 * L1CTL goes to the clients of every socket; what -N clients send has no Kc
 * filter (only -s writes /dev/shm/calypso_kc). -N 0: none.
 *
 * Original osmocon: */

/* (C) 2010,2018 by Harald Welte <laforge@gnumonks.org>
 * (C) 2010 by Holger Hans Peter Freyther <zecke@selfish.org>
 * (C) 2010 by Steve Markgraf <steve@steve-m.de>
 *
 * All Rights Reserved
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 */

#include <getopt.h>
#include <glob.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <fcntl.h>
#include <errno.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <sercomm.h>

#include <osmocom/core/linuxlist.h>
#include <osmocom/core/select.h>
#include <osmocom/core/serial.h>
#include <osmocom/core/talloc.h>
#include <osmocom/core/timer.h>
#include <osmocom/core/application.h>
#include <osmocom/core/socket.h>

#include <arpa/inet.h>

#define MODEM_BAUDRATE		B115200
#define MAX_DNLOAD_SIZE		0xFFFF
#define MAX_HDR_SIZE		128
#define MAGIC_OFFSET		0x3be2

#define DEFAULT_BEACON_INTERVAL	50000
#define ROMLOAD_INIT_BAUDRATE	B19200
#define ROMLOAD_DL_BAUDRATE	B115200
#define ROMLOAD_BLOCK_HDR_LEN	10
#define ROMLOAD_ADDRESS		0x820000

#define MTK_INIT_BAUDRATE	B19200
#define MTK_ADDRESS		0x40001400
#define MTK_BLOCK_SIZE		1024

struct tool_server *tool_server_for_dlci[256];

#define QOSMOCON_L2_MAX	16	/* qosmocon -N: at most 16 extra L1CTL sockets */

/**
 * a connection from some other tool
 */
struct tool_connection {
	struct tool_server *server;
	struct llist_head entry;
	struct osmo_fd fd;
};

/**
 * server for a tool
 */
struct tool_server {
	struct osmo_fd bfd;
	uint8_t dlci;
	int kc_filter;			/* qosmocon: Kc filter on what clients send */
	struct tool_server *next;	/* qosmocon: another server on the same DLCI */
	struct llist_head connections;
};


enum dnload_state {
	WAITING_PROMPT1,
	WAITING_PROMPT2,
	DOWNLOADING,
};

enum romload_state {
	WAITING_IDENTIFICATION,
	WAITING_PARAM_ACK,
	SENDING_BLOCKS,
	SENDING_LAST_BLOCK,
	LAST_BLOCK_SENT,
	WAITING_BLOCK_ACK,
	WAITING_CHECKSUM_ACK,
	WAITING_BRANCH_ACK,
	FINISHED,
};

enum mtk_state {
	MTK_INIT_1,
	MTK_INIT_2,
	MTK_INIT_3,
	MTK_INIT_4,
	MTK_WAIT_WRITE_ACK,
	MTK_WAIT_ADDR_ACK,
	MTK_WAIT_SIZE_ACK,
	MTK_SENDING_BLOCKS,
	MTK_WAIT_BRANCH_CMD_ACK,
	MTK_WAIT_BRANCH_ADDR_ACK,
	MTK_FINISHED,
};

enum dnload_mode {
	MODE_C123,
	MODE_C123xor,
	MODE_C140,
	MODE_C140xor,
	MODE_C155,
	MODE_ROMLOAD,
	MODE_MTK,
	MODE_INVALID,
};

struct dnload {
	enum dnload_state state;
	enum romload_state romload_state;
	enum mtk_state mtk_state;
	enum dnload_mode mode, previous_mode;
	struct osmo_fd serial_fd;
	char *filename;

	int expect_hdlc;
	int do_chainload;

	int dump_rx;
	int dump_tx;
	int beacon_interval;

	/* data to be downloaded */
	uint8_t *data;
	int data_len;

	uint8_t *write_ptr;

	/* romload: block to be downloaded */
	uint8_t *block;
	int block_len;
	uint8_t block_number;
	uint16_t block_payload_size;
	int romload_dl_checksum;
	uint8_t *block_ptr;
	uint8_t load_address[4];

	uint8_t mtk_send_size[4];
	int block_count;
	int echo_bytecount;

	struct tool_server layer2_server;
	struct tool_server layer2x_server[QOSMOCON_L2_MAX];	/* qosmocon: -N sockets */
	struct tool_server loader_server;
};


static struct dnload dnload;
static struct osmo_timer_list tick_timer;

/* Compal ramloader specific */
static const uint8_t phone_prompt1[] = { 0x1b, 0xf6, 0x02, 0x00, 0x41, 0x01, 0x40 };
static const uint8_t dnload_cmd[]    = { 0x1b, 0xf6, 0x02, 0x00, 0x52, 0x01, 0x53 };
static const uint8_t phone_prompt2[] = { 0x1b, 0xf6, 0x02, 0x00, 0x41, 0x02, 0x43 };
static const uint8_t phone_ack[]     = { 0x1b, 0xf6, 0x02, 0x00, 0x41, 0x03, 0x42 };
static const uint8_t phone_nack_magic[]= { 0x1b, 0xf6, 0x02, 0x00, 0x41, 0x03, 0x57 };
static const uint8_t phone_nack[]    = { 0x1b, 0xf6, 0x02, 0x00, 0x45, 0x53, 0x16 };
static const uint8_t ftmtool[] = { 0x66, 0x74, 0x6d, 0x74, 0x6f, 0x6f, 0x6c };
static const uint8_t phone_magic[] = { 0x31, 0x30, 0x30, 0x33 }; /* "1003" */

/* The C123 has a hard-coded check inside the ramloader that requires the
 * following bytes to be always the first four bytes of the image */
static const uint8_t data_hdr_c123[]    = { 0xee, 0x4c, 0x9f, 0x63 };

/* The C155 doesn't have some strange restriction on what the first four bytes
 *  have to be, but it starts the ramloader in THUMB mode. We use the following
 * four bytes to switch back to ARM mode:
  800100:       4778            bx      pc
  800102:       46c0            nop                     ; (mov r8, r8)
 */
static const uint8_t data_hdr_c155[]    = { 0x78, 0x47, 0xc0, 0x46 };

/* small loader that enables the bootrom and executes the TI romloader:
 * _start:
 *	ldr	r1, =0x000a0000
 * wait:
 *	subs	r1, r1, #1
 *	bne	wait
 *	ldr	r1, =0xfffffb10
 *	ldr	r2, =0x100
 *	strh	r2, [r1]
 *	ldr	pc, =0x0
 */
static const uint8_t chainloader[] = {
	0x0a, 0x18, 0xa0, 0xe3, 0x01, 0x10, 0x51, 0xe2, 0xfd, 0xff, 0xff,
	0x1a, 0x08, 0x10, 0x9f, 0xe5, 0x01, 0x2c, 0xa0, 0xe3, 0xb0, 0x20,
	0xc1, 0xe1, 0x00, 0xf0, 0xa0, 0xe3, 0x10, 0xfb, 0xff, 0xff,
};

/* Calypso romloader specific */
static const uint8_t romload_ident_cmd[] =	{ 0x3c, 0x69 };	/* <i */
static const uint8_t __attribute__((__unused__)) romload_abort_cmd[] =	{ 0x3c, 0x61 };	/* <a */
static const uint8_t romload_write_cmd[] =	{ 0x3c, 0x77 };	/* <w */
static const uint8_t romload_checksum_cmd[] =	{ 0x3c, 0x63 };	/* <c */
static const uint8_t romload_branch_cmd[] =	{ 0x3c, 0x62 };	/* <b */
static const uint8_t romload_ident_ack[] =	{ 0x3e, 0x69 };	/* >i */
static const uint8_t romload_param_ack[] =	{ 0x3e, 0x70 };	/* >p */
static const uint8_t __attribute__((__unused__)) romload_param_nack[] =	{ 0x3e, 0x50 };	/* >P */
static const uint8_t romload_block_ack[] =	{ 0x3e, 0x77 };	/* >w */
static const uint8_t romload_block_nack[] =	{ 0x3e, 0x57 };	/* >W */
static const uint8_t romload_checksum_ack[] =	{ 0x3e, 0x63 };	/* >c */
static const uint8_t romload_checksum_nack[] =	{ 0x3e, 0x43 };	/* >C */
static const uint8_t romload_branch_ack[] =	{ 0x3e, 0x62 };	/* >b */
static const uint8_t romload_branch_nack[] =	{ 0x3e, 0x42 };	/* >B */

/* romload_param: {"<p", uint8_t baudrate, uint8_t dpll, uint16_t memory_config,
 * uint8_t strobe_af, uint32_t uart_timeout} */

static const uint8_t romload_param[] = { 0x3c, 0x70, 0x00, 0x00, 0x00, 0x04,
					 0x00, 0x00, 0x00, 0x00, 0x00 };

/* MTK romloader specific */
static const uint8_t mtk_init_cmd[] =	{ 0xa0, 0x0a, 0x50, 0x05 };
static const uint8_t mtk_init_resp[] =	{ 0x5f, 0xf5, 0xaf, 0xfa };
static const uint8_t mtk_command[] =	{ 0xa1, 0xa2, 0xa4, 0xa8 };

static void beacon_timer_cb(void *p)
{
	int rc;

	if (dnload.romload_state == WAITING_IDENTIFICATION) {
		rc = write(dnload.serial_fd.fd, romload_ident_cmd,
			   sizeof(romload_ident_cmd));

		if (!(rc == sizeof(romload_ident_cmd)))
			printf("Error sending identification beacon\n");

		osmo_timer_schedule(p, 0, dnload.beacon_interval);
	}
}

static void mtk_timer_cb(void *p)
{
	int rc;

	if (dnload.mtk_state == MTK_INIT_1) {
		printf("Sending MTK romloader beacon...\n");
		rc = write(dnload.serial_fd.fd, &mtk_init_cmd[0], 1);

		if (!(rc == 1))
			printf("Error sending identification beacon\n");

		osmo_timer_schedule(p, 0, dnload.beacon_interval);
	}
}

/* Read the to-be-downloaded file, prepend header and length, append XOR sum */
int read_file(const char *filename, int chainload)
{
	int fd, rc, i;
	struct stat st;
	const uint8_t *hdr = NULL;
	int payload_size;
	int hdr_len = 0;
	uint8_t *file_data;
	uint16_t tot_len;
	uint8_t nibble;
	uint8_t running_xor = 0x02;

	if (!chainload) {
		fd = open(filename, O_RDONLY);
		if (fd < 0) {
			perror("opening file");
			exit(1);
		}

		rc = fstat(fd, &st);
		if (rc < 0) {
			perror("fstat");
			close(fd);
			return -EIO;
		}
		if ((st.st_size > MAX_DNLOAD_SIZE) && (dnload.mode != MODE_ROMLOAD)) {
			fprintf(stderr, "The maximum file size is 64kBytes (%u bytes)\n",
				MAX_DNLOAD_SIZE);
			close(fd);
			return -EFBIG;
		}
	} else {
		st.st_size = sizeof(chainloader);
	}

	free(dnload.data);
	dnload.data = NULL;

	if (dnload.mode == MODE_C140 || dnload.mode == MODE_C140xor) {
		if (st.st_size < (MAGIC_OFFSET + sizeof(phone_magic)))
			payload_size = MAGIC_OFFSET + sizeof(phone_magic);
		else {
			printf("\nThe filesize is larger than 15kb, code on "
				"the magic address will be overwritten!\nUse "
				"loader.bin and upload the application with "
				"osmoload instead!\n\n");
			payload_size = st.st_size;
		}
	} else
		payload_size = st.st_size;

	dnload.data = malloc(MAX_HDR_SIZE + payload_size);

	if (!dnload.data) {
		if (!chainload)
			close(fd);
		fprintf(stderr, "No memory\n");
		return -ENOMEM;
	}

	/* copy in the header, if any */
	switch (dnload.mode) {
	case MODE_C155:
		hdr = data_hdr_c155;
		hdr_len = sizeof(data_hdr_c155);
		break;
	case MODE_C140:
	case MODE_C140xor:
	case MODE_C123:
	case MODE_C123xor:
		hdr = data_hdr_c123;
		hdr_len = sizeof(data_hdr_c123);
		break;
	case MODE_ROMLOAD:
		break;
	default:
		break;
	}

	if (hdr && hdr_len)
		memcpy(dnload.data, hdr, hdr_len);

	/* 2 bytes for length + header */
	file_data = dnload.data + 2 + hdr_len;

	/* write the length, keep running XOR */
	tot_len = hdr_len + payload_size;
	nibble = tot_len >> 8;
	dnload.data[0] = nibble;
	running_xor ^= nibble;
	nibble = tot_len & 0xff;
	dnload.data[1] = nibble;
	running_xor ^= nibble;

	if (hdr_len && hdr) {
		memcpy(dnload.data+2, hdr, hdr_len);

		for (i = 0; i < hdr_len; i++)
			running_xor ^= hdr[i];
	}

	if (!chainload) {
		rc = read(fd, file_data, st.st_size);
		if (rc < 0) {
			perror("error reading file\n");
			free(dnload.data);
			dnload.data = NULL;
			close(fd);
			return -EIO;
		}
		if (rc < st.st_size) {
			free(dnload.data);
			dnload.data = NULL;
			close(fd);
			fprintf(stderr, "Short read of file (%d < %d)\n",
				rc, (int)st.st_size);
			return -EIO;
		}
		close(fd);
	} else {
		memcpy(file_data, chainloader, st.st_size);
	}

	dnload.data_len = (file_data+payload_size) - dnload.data;

	/* fill memory between data end and magic, add magic */
	if(dnload.mode == MODE_C140 || dnload.mode == MODE_C140xor) {
		if (st.st_size < MAGIC_OFFSET)
			memset(file_data + st.st_size, 0x00,
				payload_size - st.st_size);
		memcpy(dnload.data + MAGIC_OFFSET, phone_magic,
			sizeof(phone_magic));
	}

	/* calculate XOR sum */
	for (i = 0; i < payload_size; i++)
		running_xor ^= file_data[i];

	dnload.data[dnload.data_len++] = running_xor;

	/* initialize write pointer to start of data */
	dnload.write_ptr = dnload.data;

	printf("read_file(%s): file_size=%u, hdr_len=%u, dnload_len=%u\n",
		chainload ? "chainloader" : filename, (int)st.st_size,
		hdr_len, dnload.data_len);

	return 0;
}

static void osmocon_osmo_hexdump(const uint8_t *data, unsigned int len)
{
	int n;

	for (n=0; n < len; n++)
		printf("%02x ", data[n]);
	printf(" ");
	for (n=0; n < len; n++)
		if (isprint(data[n]))
			putchar(data[n]);
		else
			putchar('.');
	printf("\n");
}

static int romload_prepare_block(void)
{
	int i;

	int block_checksum = 5;
	int remaining_bytes;
	int fill_bytes;
	uint8_t *block_data;
	uint32_t block_address;

	dnload.block_len = ROMLOAD_BLOCK_HDR_LEN + dnload.block_payload_size;

	/* if first block, allocate memory */
	if (!dnload.block_number) {
		dnload.block = malloc(dnload.block_len);
		if (!dnload.block) {
			fprintf(stderr, "No memory\n");
			return -ENOMEM;
		}
		dnload.romload_dl_checksum = 0;
		/* initialize write pointer to start of data */
		dnload.write_ptr = dnload.data;
	}

	block_address = ROMLOAD_ADDRESS +
			(dnload.block_number * dnload.block_payload_size);

	/* prepare our block header (10 bytes) */
	memcpy(dnload.block, romload_write_cmd, sizeof(romload_write_cmd));
	dnload.block[2] = 0x01; /* block index */
	/* should normally be the block number, but hangs when sending !0x01 */
	dnload.block[3] = 0x01;	/* dnload.block_number+1 */
	dnload.block[4] = (dnload.block_payload_size >> 8) & 0xff;
	dnload.block[5] = dnload.block_payload_size & 0xff;
	dnload.block[6] = (block_address >> 24) & 0xff;
	dnload.block[7] = (block_address >> 16) & 0xff;
	dnload.block[8] = (block_address >> 8) & 0xff;
	dnload.block[9] = block_address & 0xff;

	block_data = dnload.block + ROMLOAD_BLOCK_HDR_LEN;
	dnload.write_ptr = dnload.data + 2 +
			(dnload.block_payload_size * dnload.block_number);

	remaining_bytes = dnload.data_len - 3 -
			(dnload.block_payload_size * dnload.block_number);

	memcpy(block_data, dnload.write_ptr, OSMO_MIN(dnload.block_payload_size, remaining_bytes));

	if (remaining_bytes <= dnload.block_payload_size) {
		fill_bytes = (dnload.block_payload_size - remaining_bytes);
		memset(block_data + remaining_bytes, 0x00, fill_bytes);
		dnload.romload_state = SENDING_LAST_BLOCK;
	} else {
		dnload.romload_state = SENDING_BLOCKS;
	}

	/* block checksum is lsb of ~(5 + block_size_lsb +  all bytes of
	 * block_address + all data bytes) */
	for (i = 5; i < ROMLOAD_BLOCK_HDR_LEN + dnload.block_payload_size; i++)
		block_checksum += dnload.block[i];

	/* checksum is lsb of ~(sum of LSBs of all block checksums) */
	dnload.romload_dl_checksum += ~(block_checksum) & 0xff;

	/* initialize block pointer to start of block */
	dnload.block_ptr = dnload.block;

	dnload.block_number++;
	osmo_fd_update_when(&dnload.serial_fd, 0, OSMO_FD_READ | OSMO_FD_WRITE);
	return 0;
}

static int mtk_prepare_block(void)
{
	int i;
	int remaining_bytes;
	int fill_bytes;
	uint8_t *block_data;
	uint8_t tmp_byteswap;
	uint32_t tmp_size;

	dnload.block_len = MTK_BLOCK_SIZE;
	dnload.echo_bytecount = 0;

	/* if first block, allocate memory */
	if (!dnload.block_number) {
		dnload.block = malloc(dnload.block_len);
		if (!dnload.block) {
			fprintf(stderr, "No memory\n");
			return -ENOMEM;
		}

		/* calculate the number of blocks we need to send */
		dnload.block_count = (dnload.data_len-3) / MTK_BLOCK_SIZE;
		/* add one more block if no multiple of blocksize */
		if((dnload.data_len-3) % MTK_BLOCK_SIZE)
			dnload.block_count++;

		/* divide by 2, since we have to tell the mtk loader the size
		 * as count of uint16 (odd transfer sizes are not possible) */
		tmp_size = (dnload.block_count * MTK_BLOCK_SIZE)/2;
		dnload.mtk_send_size[0] = (tmp_size >> 24) & 0xff;
		dnload.mtk_send_size[1] = (tmp_size >> 16) & 0xff;
		dnload.mtk_send_size[2] = (tmp_size >> 8) & 0xff;
		dnload.mtk_send_size[3] = tmp_size & 0xff;

		/* initialize write pointer to start of data */
		dnload.write_ptr = dnload.data;
	}

	block_data = dnload.block;
	dnload.write_ptr = dnload.data + 2 +
			(dnload.block_len * dnload.block_number);

	remaining_bytes = dnload.data_len - 3 -
			(dnload.block_len * dnload.block_number);

	memcpy(block_data, dnload.write_ptr, MTK_BLOCK_SIZE);

	if (remaining_bytes <= MTK_BLOCK_SIZE) {
		fill_bytes = (MTK_BLOCK_SIZE - remaining_bytes);
		printf("Preparing the last block, filling %i bytes\n",
			fill_bytes);
		memset(block_data + remaining_bytes, 0x00, fill_bytes);
		dnload.romload_state = SENDING_LAST_BLOCK;
	} else {
		dnload.romload_state = SENDING_BLOCKS;
		printf("Preparing block %i\n", dnload.block_number+1);
	}

	/* for the mtk romloader we need to swap MSB <-> LSB */
	for (i = 0; i < dnload.block_len; i += 2) {
		tmp_byteswap = dnload.block[i];
		dnload.block[i] = dnload.block[i+1];
		dnload.block[i+1] = tmp_byteswap;
	}

	/* initialize block pointer to start of block */
	dnload.block_ptr = dnload.block;

	dnload.block_number++;
	return 0;
}

/* qosmocon [2026-12-06]: ">w" read while the block was still being written */
static int romload_early_ack;

/* The phone acked the block: next block, or the checksum after the last one */
static void romload_block_acked(void)
{
	int rc;

	if (dnload.romload_state == LAST_BLOCK_SENT) {
		/* send the checksum */
		uint8_t final_checksum =
			(~(dnload.romload_dl_checksum) & 0xff);
		rc = write(dnload.serial_fd.fd,
			   romload_checksum_cmd,
			   sizeof(romload_checksum_cmd));
		rc = write(dnload.serial_fd.fd,
			   &final_checksum, 1);
		(void)rc;
		dnload.romload_state = WAITING_CHECKSUM_ACK;
	} else
		romload_prepare_block();
}

static int handle_write_block(void)
{
	int bytes_left, write_len, rc;
	int progress = 100 * (dnload.block_number * dnload.block_payload_size)
		       / dnload.data_len;

	if (dnload.block_ptr >= dnload.block + dnload.block_len) {
		printf("Progress: %i%%\r", progress);
		fflush(stdout);
		dnload.write_ptr = dnload.data;
		osmo_fd_write_disable(&dnload.serial_fd);
		if (dnload.romload_state == SENDING_LAST_BLOCK) {
			dnload.romload_state = LAST_BLOCK_SENT;
			printf("Finished, sent %i blocks in total\n",
				dnload.block_number);
		} else {
			dnload.romload_state = WAITING_BLOCK_ACK;
		}
		if (romload_early_ack) {
			romload_early_ack = 0;
			romload_block_acked();
		}

		return 0;
	}

	/* try to write a maximum of block_len bytes */
	bytes_left = (dnload.block + dnload.block_len) - dnload.block_ptr;
	write_len = dnload.block_len;
	if (bytes_left < dnload.block_len)
		write_len = bytes_left;

	rc = write(dnload.serial_fd.fd, dnload.block_ptr, write_len);
	if (rc < 0) {
		perror("Error during write");
		return rc;
	}

	dnload.block_ptr += rc;

	return 0;
}

#define WRITE_BLOCK	4096

static int handle_write_dnload(void)
{
	int bytes_left, write_len, rc;
	uint8_t xor_init = 0x02;

	printf("handle_write(): ");
	if (dnload.write_ptr == dnload.data) {
		/* no bytes have been transferred yet */
		switch (dnload.mode) {
		case MODE_C155:
		case MODE_C140xor:
		case MODE_C123xor:
			rc = write(dnload.serial_fd.fd, &xor_init, 1);
			OSMO_ASSERT(rc == 1);
			break;
		default:
			break;
		}
	} else if (dnload.write_ptr >= dnload.data + dnload.data_len) { 
		printf("finished\n");
		dnload.write_ptr = dnload.data;
		osmo_fd_write_disable(&dnload.serial_fd);
		return 1;
	}

	/* try to write a maximum of WRITE_BLOCK bytes */
	bytes_left = (dnload.data + dnload.data_len) - dnload.write_ptr;
	write_len = WRITE_BLOCK;
	if (bytes_left < WRITE_BLOCK)
		write_len = bytes_left;

	rc = write(dnload.serial_fd.fd, dnload.write_ptr, write_len);
	if (rc < 0) {
		perror("Error during write");
		return rc;
	}
	OSMO_ASSERT(rc == write_len);

	dnload.write_ptr += rc;

	printf("%u bytes (%lu/%u)\n", rc, dnload.write_ptr - dnload.data,
		dnload.data_len);

	return 0;
}

static int handle_sercomm_write(void)
{
	uint8_t buffer[256];
	int i, count = 0, end = 0;

	for (i = 0; i < sizeof(buffer); i++) {
		if (sercomm_drv_pull(&buffer[i]) == 0) {
			end = 1;
			break;
		}
		count++;
	}

	if (count) {
		if (write(dnload.serial_fd.fd, buffer, count) != count)
			perror("short write");
	}

	if (end)
		osmo_fd_write_disable(&dnload.serial_fd);

	return 0;
}

static int handle_write(void)
{
	/* TODO: simplify this again (global state: downloading, sercomm) */
	switch (dnload.mode) {
	case MODE_ROMLOAD:
		switch (dnload.romload_state) {
		case SENDING_BLOCKS:
		case SENDING_LAST_BLOCK:
			return handle_write_block();
		default:
			return handle_sercomm_write();
		}
		break;
	case MODE_MTK:
		switch (dnload.mtk_state) {
		case MTK_SENDING_BLOCKS:
			return handle_write_block();
		default:
			return handle_sercomm_write();
		}
		break;
	default:
		switch (dnload.state) {
		case DOWNLOADING:
			return handle_write_dnload();
		default:
			return handle_sercomm_write();
		}
	}

	return 0;
}

static uint8_t buffer[sizeof(phone_prompt1)];
static uint8_t *bufptr = buffer;

static void hdlc_send_to_phone(uint8_t dlci, uint8_t *data, int len)
{
	struct msgb *msg;
	uint8_t *dest;

	if(dnload.dump_tx) {
		printf("hdlc_send(dlci=%u): ", dlci);
		osmocon_osmo_hexdump(data, len);
	}

	if (len > 512) {
		fprintf(stderr, "Too much data to send. %u\n", len);
		return;
	}

	/* push the message into the stack */
	msg = sercomm_alloc_msgb(512);
	if (!msg) {
		fprintf(stderr, "Failed to create data for the frame.\n");
		return;
	}

	/* copy the data */
	dest = msgb_put(msg, len);
	memcpy(dest, data, len);

	sercomm_sendmsg(dlci, msg);

	osmo_fd_write_enable(&dnload.serial_fd);
}

static void hdlc_console_cb(uint8_t dlci, struct msgb *msg)
{
	write(1, msg->data, msg->len);
	msgb_free(msg);
}

static void hdlc_tool_cb(uint8_t dlci, struct msgb *msg)
{
	struct tool_server *srv = tool_server_for_dlci[dlci];

	if(dnload.dump_rx) {
		printf("hdlc_recv(dlci=%u): ", dlci);
		osmocon_osmo_hexdump(msg->data, msg->len);
	}

	if(srv) {
		struct tool_connection *con;
		uint16_t *len;

		len = (uint16_t *) msgb_push(msg, 2);
		*len = htons(msg->len - sizeof(*len));

		/* qosmocon: every server of this DLCI gets the message */
		for (; srv; srv = srv->next)
		llist_for_each_entry(con, &srv->connections, entry) {
			if (write(con->fd.fd, msg->data, msg->len) != msg->len) {
				fprintf(stderr,
					"Failed to write msg to the socket..\n");
				continue;
			}
		}
	}

	msgb_free(msg);
}

static int handle_buffer(int buf_used_len)
{
	int nbytes, buf_left, i;

	buf_left = buf_used_len - (bufptr - buffer);
	if (buf_left <= 0) {
		memmove(buffer, buffer+1, buf_used_len-1);
		bufptr -= 1;
		buf_left = 1;
	}

	nbytes = read(dnload.serial_fd.fd, bufptr, buf_left);
	if (nbytes <= 0)
		return nbytes;

	if (!dnload.expect_hdlc) {
		printf("got %i bytes from modem, ", nbytes);
		printf("data looks like: ");
		osmocon_osmo_hexdump(bufptr, nbytes);
	} else {
		for (i = 0; i < nbytes; ++i)
			if (sercomm_drv_rx_char(bufptr[i]) == 0)
				printf("Dropping sample '%c'\n", bufptr[i]);
	}

	return nbytes;
}

/* Compal ramloader */
static int handle_read(void)
{
	int rc, nbytes;

	nbytes = handle_buffer(sizeof(buffer));
	if (nbytes <= 0)
		return nbytes;

	if (!memcmp(buffer, phone_prompt1, sizeof(phone_prompt1))) {
		printf("Received PROMPT1 from phone, responding with CMD\n");
		dnload.expect_hdlc = 0;
		dnload.state = WAITING_PROMPT2;
		if(dnload.filename) {
			rc = write(dnload.serial_fd.fd, dnload_cmd, sizeof(dnload_cmd));

			/* re-read file */
			rc = read_file(dnload.filename, dnload.do_chainload);
			if (rc < 0) {
				fprintf(stderr, "read_file(%s) failed with %d\n",
						dnload.filename, rc);
				exit(1);
			}
		}
	} else if (!memcmp(buffer, phone_prompt2, sizeof(phone_prompt2))) {
		printf("Received PROMPT2 from phone, starting download\n");
		osmo_fd_update_when(&dnload.serial_fd, 0, OSMO_FD_READ | OSMO_FD_WRITE);
		dnload.state = DOWNLOADING;
	} else if (!memcmp(buffer, phone_ack, sizeof(phone_ack))) {
		printf("Received DOWNLOAD ACK from phone, your code is"
			" running now!\n");
		osmo_fd_update_when(&dnload.serial_fd, 0, OSMO_FD_READ);
		dnload.state = WAITING_PROMPT1;
		dnload.write_ptr = dnload.data;
		dnload.expect_hdlc = 1;

		/* check for romloader chainloading mode used as a workaround
		 * for the magic on the C139/C140 and J100i */
		if (dnload.do_chainload) {
			printf("Enabled Compal ramloader -> Calypso romloader"
				" chainloading mode\n");
			bufptr = buffer;
			dnload.previous_mode = dnload.mode;
			dnload.mode = MODE_ROMLOAD;
			osmo_serial_set_baudrate(dnload.serial_fd.fd, ROMLOAD_INIT_BAUDRATE);
			tick_timer.cb = &beacon_timer_cb;
			tick_timer.data = &tick_timer;
			osmo_timer_schedule(&tick_timer, 0, dnload.beacon_interval);
		}
	} else if (!memcmp(buffer, phone_nack, sizeof(phone_nack))) {
		printf("Received DOWNLOAD NACK from phone, something went"
			" wrong :(\n");
		osmo_fd_update_when(&dnload.serial_fd, 0, OSMO_FD_READ);
		dnload.state = WAITING_PROMPT1;
		dnload.write_ptr = dnload.data;
	} else if (!memcmp(buffer, phone_nack_magic, sizeof(phone_nack_magic))) {
		printf("Received MAGIC NACK from phone, you need to"
			" have \"1003\" at 0x803ce0\n");
		osmo_fd_update_when(&dnload.serial_fd, 0, OSMO_FD_READ);
		dnload.state = WAITING_PROMPT1;
		dnload.write_ptr = dnload.data;
	} else if (!memcmp(buffer, ftmtool, sizeof(ftmtool))) {
		printf("Received FTMTOOL from phone, ramloader has aborted\n");
		osmo_fd_update_when(&dnload.serial_fd, 0, OSMO_FD_READ);
		dnload.state = WAITING_PROMPT1;
		dnload.write_ptr = dnload.data;
	}
	bufptr += nbytes;

	return nbytes;
}

/* "Calypso non-secure romloader" */
static int handle_read_romload(void)
{
	int rc, nbytes, buf_used_len;

	/* virtually limit buffer length for romloader, since responses
	 * are shorter and vary in length */

	switch (dnload.romload_state) {
	case WAITING_PARAM_ACK:
		buf_used_len = 4;	/* ">p" + uint16_t len */
		break;
	case WAITING_CHECKSUM_ACK:
		buf_used_len = 3;	/* ">c" + uint8_t checksum */
		break;
	case FINISHED:
		buf_used_len = sizeof(buffer);
		break;
	default:
		buf_used_len = 2;	/* ">*" */
	}

	nbytes = handle_buffer(buf_used_len);
	if (nbytes <= 0)
		return nbytes;

	switch (dnload.romload_state) {
	case WAITING_IDENTIFICATION:
		if (memcmp(buffer, romload_ident_ack,
			    sizeof(romload_ident_ack)))
			break;

		printf("Received ident ack from phone, sending "
			"parameter sequence\n");
		dnload.expect_hdlc = 1;
		dnload.romload_state = WAITING_PARAM_ACK;
		rc = write(dnload.serial_fd.fd, romload_param,
			   sizeof(romload_param));
		/* re-read file */
		rc = read_file(dnload.filename, 0);
		if (rc < 0) {
			fprintf(stderr, "read_file(%s) failed with %d\n",
				dnload.filename, rc);
			exit(1);
		}
		break;
	case WAITING_PARAM_ACK:
		if (memcmp(buffer, romload_param_ack,
			    sizeof(romload_param_ack)))
			break;
		/* qosmocon [2026-12-06]: ">p" seen, but the block size (2 more bytes)
		 * may not have arrived yet: wait for it, or a stale size is taken and
		 * the download stalls after the first block */
		if ((bufptr - buffer) + nbytes < 4)
			break;

		printf("Received parameter ack from phone, "
			"starting download\n");
		osmo_serial_set_baudrate(dnload.serial_fd.fd, ROMLOAD_DL_BAUDRATE);

		/* using the max blocksize the phone tells us */
		dnload.block_payload_size = ((buffer[3] << 8) + buffer[2]);
		dnload.block_payload_size -= ROMLOAD_BLOCK_HDR_LEN;
		printf("Block size %u\n", dnload.block_payload_size);
		dnload.romload_state = SENDING_BLOCKS;
		dnload.block_number = 0;
		romload_prepare_block();
		bufptr -= 2;
		break;
	case WAITING_BLOCK_ACK:
	case LAST_BLOCK_SENT:
		if (!memcmp(buffer, romload_block_ack,
			    sizeof(romload_block_ack))) {
			romload_block_acked();
		} else if (!memcmp(buffer, romload_block_nack,
				   sizeof(romload_block_nack))) {
			printf("Received block nack from phone, "
				"something went wrong, aborting\n");
			osmo_serial_set_baudrate(dnload.serial_fd.fd, ROMLOAD_INIT_BAUDRATE);
			dnload.romload_state = WAITING_IDENTIFICATION;
			osmo_timer_schedule(&tick_timer, 0, dnload.beacon_interval);
		}
		break;
	case SENDING_BLOCKS:
	case SENDING_LAST_BLOCK:
		/* qosmocon [2026-12-06]: QEMU acks the block the moment its last byte is in,
		 * before the next write callback has moved us to WAITING_BLOCK_ACK: keep
		 * that ack (it was dropped here, the download stalled at a random %) */
		if (!memcmp(buffer, romload_block_ack, sizeof(romload_block_ack)))
			romload_early_ack = 1;
		break;
	case WAITING_CHECKSUM_ACK:
		if (!memcmp(buffer, romload_checksum_ack,
			    sizeof(romload_checksum_ack))) {

			rc = write(dnload.serial_fd.fd, romload_branch_cmd,
				   sizeof(romload_branch_cmd));
			rc = write(dnload.serial_fd.fd, &dnload.load_address,
				   sizeof(dnload.load_address));
			dnload.romload_state = WAITING_BRANCH_ACK;
			bufptr -= 1;
		} else if (!memcmp(buffer, romload_checksum_nack,
				   sizeof(romload_checksum_nack))) {
			printf("Checksum on phone side (0x%02x) doesn't "
				"match ours, aborting\n", ~buffer[2]);
			osmo_serial_set_baudrate(dnload.serial_fd.fd, ROMLOAD_INIT_BAUDRATE);
			dnload.romload_state = WAITING_IDENTIFICATION;
			osmo_timer_schedule(&tick_timer, 0, dnload.beacon_interval);
			bufptr -= 1;
		}
		break;
	case WAITING_BRANCH_ACK:
		if (!memcmp(buffer, romload_branch_ack,
			    sizeof(romload_branch_ack))) {
			printf("Received branch ack, your code is running now!\n");
			osmo_fd_update_when(&dnload.serial_fd, 0, OSMO_FD_READ);
			dnload.romload_state = FINISHED;
			dnload.write_ptr = dnload.data;
			dnload.expect_hdlc = 1;

			if (!dnload.do_chainload)
				break;

			/* if using chainloading mode, switch back to the Compal
			 * ramloader settings to make sure the auto-reload
			 * feature works */
			bufptr = buffer;
			dnload.mode = dnload.previous_mode;
			dnload.romload_state = WAITING_IDENTIFICATION;
			osmo_serial_set_baudrate(dnload.serial_fd.fd, MODEM_BAUDRATE);
		} else if (!memcmp(buffer, romload_branch_nack,
			   sizeof(romload_branch_nack))) {
			printf("Received branch nack, aborting\n");
			osmo_serial_set_baudrate(dnload.serial_fd.fd, ROMLOAD_INIT_BAUDRATE);
			dnload.romload_state = WAITING_IDENTIFICATION;
			osmo_timer_schedule(&tick_timer, 0, dnload.beacon_interval);
		}
		break;
	default:
		break;
	}

	bufptr += nbytes;
	return nbytes;
}

/* MTK romloader */
static int handle_read_mtk(void)
{
	int rc, nbytes, buf_used_len;

	switch (dnload.mtk_state) {
	case MTK_WAIT_ADDR_ACK:
	case MTK_WAIT_SIZE_ACK:
	case MTK_WAIT_BRANCH_ADDR_ACK:
		buf_used_len = 4;
		break;
	case MTK_FINISHED:
		buf_used_len = sizeof(buffer);
		break;
	default:
		buf_used_len = 1;
	}

	nbytes = handle_buffer(buf_used_len);
	if (nbytes <= 0)
		return nbytes;

	switch (dnload.mtk_state) {
	case MTK_INIT_1:
		if (!(buffer[0] == mtk_init_resp[0]))
			break;
		dnload.mtk_state = MTK_INIT_2;
		printf("Received init magic byte 1\n");
		rc = write(dnload.serial_fd.fd, &mtk_init_cmd[1], 1);
		break;
	case MTK_INIT_2:
		if (!(buffer[0] == mtk_init_resp[1]))
			break;
		dnload.mtk_state = MTK_INIT_3;
		printf("Received init magic byte 2\n");
		rc = write(dnload.serial_fd.fd, &mtk_init_cmd[2], 1);
		break;
	case MTK_INIT_3:
		if (!(buffer[0] == mtk_init_resp[2]))
			break;
		dnload.mtk_state = MTK_INIT_4;
		printf("Received init magic byte 3\n");
		rc = write(dnload.serial_fd.fd, &mtk_init_cmd[3], 1);
		break;
	case MTK_INIT_4:
		if (!(buffer[0] == mtk_init_resp[3]))
			break;
		dnload.mtk_state = MTK_WAIT_WRITE_ACK;
		printf("Received init magic byte 4, requesting write\n");
		rc = write(dnload.serial_fd.fd, &mtk_command[0], 1);
		break;
	case MTK_WAIT_WRITE_ACK:
		if (!(buffer[0] == mtk_command[0]))
			break;
		dnload.mtk_state = MTK_WAIT_ADDR_ACK;
		printf("Received write ack, sending load address\n");

		rc = write(dnload.serial_fd.fd, &dnload.load_address,
			   sizeof(dnload.load_address));
		break;
	case MTK_WAIT_ADDR_ACK:
		if (memcmp(buffer, dnload.load_address,
			    sizeof(dnload.load_address)))
			break;
		printf("Received address ack from phone, sending loadsize\n");
		/* re-read file */
		rc = read_file(dnload.filename, 0);
		if (rc < 0) {
			fprintf(stderr, "read_file(%s) failed with %d\n",
				dnload.filename, rc);
			exit(1);
		}
		dnload.block_number = 0;
		mtk_prepare_block();
		dnload.mtk_state = MTK_WAIT_SIZE_ACK;
		rc = write(dnload.serial_fd.fd, &dnload.mtk_send_size,
			   sizeof(dnload.mtk_send_size));
		break;
	case MTK_WAIT_SIZE_ACK:
		if (memcmp(buffer, dnload.mtk_send_size,
			    sizeof(dnload.mtk_send_size)))
			break;
		printf("Received size ack\n");
		dnload.expect_hdlc = 1;
		dnload.mtk_state = MTK_SENDING_BLOCKS;
		osmo_fd_update_when(&dnload.serial_fd, 0, OSMO_FD_READ | OSMO_FD_WRITE);
		bufptr -= 3;
		break;
	case MTK_SENDING_BLOCKS:
		if (!(buffer[0] == dnload.block[dnload.echo_bytecount]))
			printf("Warning: Byte %i of Block %i doesn't match,"
				" check your serial connection!\n",
				dnload.echo_bytecount, dnload.block_number);
		dnload.echo_bytecount++;

		if ((dnload.echo_bytecount+1) > MTK_BLOCK_SIZE) {
			if ( dnload.block_number == dnload.block_count) {
				rc = write(dnload.serial_fd.fd,
					   &mtk_command[3], 1);
				printf("Sending branch command\n");
				dnload.expect_hdlc = 0;
				dnload.mtk_state = MTK_WAIT_BRANCH_CMD_ACK;
				break;
			}
			printf("Received Block %i preparing next block\n",
				dnload.block_number);
			mtk_prepare_block();
			osmo_fd_update_when(&dnload.serial_fd, 0, OSMO_FD_READ | OSMO_FD_WRITE);
		}
		break;
	case MTK_WAIT_BRANCH_CMD_ACK:
		if (!(buffer[0] == mtk_command[3]))
			break;
		dnload.mtk_state = MTK_WAIT_BRANCH_ADDR_ACK;
		printf("Received branch command ack, sending address\n");

		rc = write(dnload.serial_fd.fd, &dnload.load_address,
			   sizeof(dnload.load_address));
		break;
	case MTK_WAIT_BRANCH_ADDR_ACK:
		if (memcmp(buffer, dnload.load_address,
			    sizeof(dnload.load_address)))
			break;
		printf("Received branch address ack, code should run now\n");
		osmo_serial_set_baudrate(dnload.serial_fd.fd, MODEM_BAUDRATE);
		osmo_fd_update_when(&dnload.serial_fd, 0, OSMO_FD_READ);
		dnload.mtk_state = MTK_FINISHED;
		dnload.write_ptr = dnload.data;
		dnload.expect_hdlc = 1;
		break;
	default:
		break;
	}

	bufptr += nbytes;
	return nbytes;
}

static int serial_read(struct osmo_fd *fd, unsigned int flags)
{
	int rc;
	if (flags & OSMO_FD_READ) {
		switch (dnload.mode) {
			case MODE_ROMLOAD:
				while ((rc = handle_read_romload()) > 0);
				break;
			case MODE_MTK:
				while ((rc = handle_read_mtk()) > 0);
				break;
			default:
				while ((rc = handle_read()) > 0);
				break;
		}
		if (rc == 0)
			exit(2);
	}

	if (flags & OSMO_FD_WRITE) {
		rc = handle_write();
		if (rc == 1)
			dnload.state = WAITING_PROMPT1;
	}
	return 0;
}

static int parse_mode(const char *arg)
{
	if (!strcasecmp(arg, "c123"))
		return MODE_C123;
	else if (!strcasecmp(arg, "c123xor"))
		return MODE_C123xor;
	else if (!strcasecmp(arg, "c140"))
		return MODE_C140;
	else if (!strcasecmp(arg, "c140xor"))
		return MODE_C140xor;
	else if (!strcasecmp(arg, "c155"))
		return MODE_C155;
	else if (!strcasecmp(arg, "romload"))
		return MODE_ROMLOAD;
	else if (!strcasecmp(arg, "mtk"))
		return MODE_MTK;

	return MODE_INVALID;
}

#define FW_URL "https://github.com/bbaranoff/firmware/raw/main/board/compal_e88/layer1.highram"
#define HELP_TEXT \
	"[ -v | -h ] [ -d [t][r] ] [ -p /dev/ttyXXXX ]\n" \
	"\t\t [ -c ] (enable chainloading of highram-images)\n" \
	"\t\t [ -s /tmp/osmocom_l2 ]\n" \
	"\t\t [ -l /tmp/osmocom_loader ]\n" \
	"\t\t [ -m {c123,c123xor,c140,c140xor,c155,romload,mtk} ]\n" \
	"\t\t [ -i beacon-interval (mS) ]\n" \
	"\t\t  file.bin\n\n" \
	"* Open serial port /dev/ttyXXXX (connected to your phone)\n" \
	"* Perform handshaking with the ramloader in the phone\n" \
	"* Download file.bin to the attached phone (base address 0x00800100)\n\n" \
	"qosmocon : without -p, the phone is a QEMU Calypso started here:\n" \
	"\t\t [ -Q qemu-system-arm ] (default: $QOSMOCON_QEMU, next to qosmocon, PATH)\n" \
	"\t\t [ -k firmware.elf ] (-kernel; default: file.bin with .elf)\n" \
	"\t\t [ -L qemu.log ] [ -P qemu.pid ] [ -o modem.pty ]\n" \
	"\t\t [ -n ] QEMU only, nothing downloaded (flash firmware: -- -drive ...)\n" \
	"\t\t [ -N n ] n more L1CTL sockets, like -s: /tmp/osmocom_l2_1 .. _n\n" \
	"\t\t         (default 1, at most 16, 0: none; no Kc filter on them)\n" \
	"\t\t [ -D /tmp/calypso_dsp.sock | none ] the DSP (dspcon), taken HOT: before or after,\n" \
	"\t\t         it may leave and come back (the firmware reboots); default\n" \
	"\t\t         $CALYPSO_DSP_EXTERN, else /tmp/calypso_dsp.sock; none: no external DSP\n" \
	"\t\t [ -- qemu arguments ]\n\n" \
	"qosmocon alone (no file.bin, no -k, no -n, no -p) is the command of the bench:\n" \
	"\t\t qosmocon -m romload -i 100 $GSM_ROOT/firmware/board/compal_e88/layer1.highram.bin\n" \
	"\t\t ($GSM_ROOT: /opt/GSM by default; another image: $QOSMOCON_FIRMWARE or file.bin;\n" \
	"\t\t  the DSP beside it: dspcon, see dspcon -h)\n\n" \
	"The firmware (OsmocomBB layer1, compal_e88) is in no package. It is in the firmware repository:\n" \
	"\t\t " FW_URL ".bin\n" \
	"\t\t " FW_URL ".elf\n" \
	"qosmocon --dl-l1-web fetches both there, then ends (your choice: nothing is fetched without it).\n" \
	"By hand (the .elf is the -kernel of QEMU, next to the .bin):\n" \
	"\t\t mkdir -p /opt/GSM/firmware/board/compal_e88 && cd /opt/GSM/firmware/board/compal_e88\n" \
	"\t\t curl -fLO " FW_URL ".bin -O " FW_URL ".elf\n" \
	"or the whole repository: git clone https://github.com/bbaranoff/firmware /opt/GSM/firmware\n"

/* [2026-12-06] fs.protected_regular: in /dev/shm (sticky), opening with O_CREAT a file that
 * ANOTHER user owns is refused (EACCES), root included, unless the owner is the owner of the
 * directory (root). A bench run once as a user then as root left such files: c54x_exe died on
 * calypso_api_ram, QEMU silently stopped publishing calypso_horloge (no registration: the
 * bridge dated the uplink 300 000 frames off). Root gives them to root, 0666: every account
 * can then reopen them. Another account can only be told. */
static void shm_partage(void)
{
	glob_t g;
	struct stat sb;
	size_t i;
	int autres = 0;

	if (glob("/dev/shm/calypso_*", 0, NULL, &g) != 0)
		return;
	for (i = 0; i < g.gl_pathc; i++) {
		if (lstat(g.gl_pathv[i], &sb) != 0 || !S_ISREG(sb.st_mode))
			continue;
		if (geteuid() == 0) {
			if (sb.st_uid != 0 && chown(g.gl_pathv[i], 0, 0) != 0)
				autres++;
			chmod(g.gl_pathv[i], 0666);
		} else if (sb.st_uid != 0 && sb.st_uid != geteuid()) {
			autres++;
		}
	}
	globfree(&g);
	if (autres)
		fprintf(stderr, "%d file(s) /dev/shm/calypso_* belong to another account: the phone cannot "
			"reopen them. As root: chown root /dev/shm/calypso_*\n", autres);
}

static int usage(const char *name)
{
	printf("Usage: %s ", name);
	printf(HELP_TEXT);
	exit(2);
}

static int version(const char *name)
{
	printf("%s version %s\n", name, PACKAGE_VERSION);
	exit(2);
}

static int un_tool_read(struct osmo_fd *fd, unsigned int flags)
{
	int rc, c;
	uint16_t length = 0xffff;
	uint8_t buf[4096];
	struct tool_connection *con = (struct tool_connection *)fd->data;

	c = 0;
	while(c < 2) {
		rc = read(fd->fd, buf + c, 2 - c);
		if(rc == 0) {
			// disconnect
			goto close;
		}
		if(rc < 0) {
			if(errno == EAGAIN) {
				continue;
			}
			fprintf(stderr, "Err from socket: %s\n", strerror(errno));
			goto close;
		}
		c += rc;
	}

	memcpy(&length, buf, sizeof length);
	length = ntohs(length);

	c = 0;
	while(c < length) {
		rc = read(fd->fd, buf + c, length - c);
		if(rc == 0) {
			// disconnect
			goto close;
		}
		if(rc < 0) {
			if(errno == EAGAIN) {
				continue;
			}
			fprintf(stderr, "Err from socket: %s\n", strerror(errno));
			goto close;
		}
		c += rc;
	}

	/* === FILTRE Kc en amont du firmware (chiffrement A5) ===
	 * Capture L1CTL_CRYPTO_REQ (mobile -> L1) et ecrit /dev/shm/calypso_kc
	 * pour qemu_wrap (cipher UL) + si_bridge/grgsm (decipher DL).
	 * Layout fichier (32o): [0..3]seq LE [4]algo [5]key_len=8 [6..13]Kc [14]key_seq(CKSN)
	 * NE TOUCHE PAS au firmware. */
	if (!con->server->kc_filter) {
		/* qosmocon: extra L1CTL socket (-N), no Kc filter */
	} else if (length >= 10 && buf[0] == 0x15 /* L1CTL_CRYPTO_REQ */) {
		uint8_t algo = buf[8];
		uint8_t klen = buf[9];
		unsigned i;
		fprintf(stderr, "[osmocon] CRYPTO_REQ FILTRE: len=%u algo=%u key_len=%u key=",
			length, algo, klen);
		for (i = 10; i < length && i < 32; i++)
			fprintf(stderr, "%02x", buf[i]);
		fprintf(stderr, "\n");
		if (algo) {
			static uint32_t kc_seq = 0;
			uint8_t kc[32];
			/* key_seq (CKSN) : 9e octet quand key_len=9, sinon inconnu */
			uint8_t key_seq = (klen == 9 && length >= 19) ? buf[18] : 0xff;
			FILE *kf;
			memset(kc, 0, sizeof(kc));
			kc_seq++;
			memcpy(kc, &kc_seq, 4);
			kc[4] = algo;
			kc[5] = 8;                 /* on stocke toujours 8 octets de Kc */
			memcpy(kc + 6, &buf[10], 8);
			kc[14] = key_seq;
			kf = fopen("/dev/shm/calypso_kc", "wb");
			if (kf) { fwrite(kc, 1, sizeof(kc), kf); fclose(kf); }
			fprintf(stderr, "[osmocon] Kc ecrit (seq=%u algo=%u cksn=0x%02x)\n",
				kc_seq, algo, key_seq);
			if (klen != 8)
				buf[9] = 8;        /* force key_len=8 (inert: corruption en aval) */
		} else {
			/* algo=0 : pas de chiffrement -> efface le Kc */
			uint8_t zero[32];
			FILE *kf;
			memset(zero, 0, sizeof(zero));
			kf = fopen("/dev/shm/calypso_kc", "wb");
			if (kf) { fwrite(zero, 1, sizeof(zero), kf); fclose(kf); }
		}
	} else if (length >= 1 && (buf[0] == 0x05 /* DM_EST_REQ */ ||
				  buf[0] == 0x12 /* DM_REL_REQ */)) {
		/* nouveau canal dedie ou release -> repart en clair */
		uint8_t zero[32];
		FILE *kf;
		memset(zero, 0, sizeof(zero));
		kf = fopen("/dev/shm/calypso_kc", "wb");
		if (kf) { fwrite(zero, 1, sizeof(zero), kf); fclose(kf); }
	}

	hdlc_send_to_phone(con->server->dlci, buf, length);

	return 0;
close:

	close(fd->fd);
	osmo_fd_unregister(fd);
	llist_del(&con->entry);
	talloc_free(con);
	return -1;
}

/* accept a new connection */
static int tool_accept(struct osmo_fd *fd, unsigned int flags)
{
	struct tool_server *srv = (struct tool_server *)fd->data;
	struct tool_connection *con;
	struct sockaddr_un un_addr;
	socklen_t len;
	int rc;

	len = sizeof(un_addr);
	rc = accept(fd->fd, (struct sockaddr *) &un_addr, &len);
	if (rc < 0) {
		fprintf(stderr, "Failed to accept a new connection.\n");
		return -1;
	}

	con = talloc_zero(NULL, struct tool_connection);
	if (!con) {
		fprintf(stderr, "Failed to create tool connection.\n");
		close(rc);
		return -1;
	}

	con->server = srv;

	osmo_fd_setup(&con->fd, rc, OSMO_FD_READ, un_tool_read, con, 0);
	if (osmo_fd_register(&con->fd) != 0) {
		fprintf(stderr, "Failed to register the fd.\n");
		talloc_free(con);
		close(rc);
		return -1;
	}

	llist_add(&con->entry, &srv->connections);
	return 0;
}

/*
 * Register and start a tool server
 */
static int register_tool_server(struct tool_server *ts,
				const char *path,
				uint8_t dlci)
{
	struct osmo_fd *bfd = &ts->bfd;
	int rc;

	rc = osmo_sock_unix_init_ofd(bfd, SOCK_STREAM, 0, path, OSMO_SOCK_F_BIND);
	if (rc < 0) {
		fprintf(stderr, "Failed to create Unix Domain Socket.\n");
		return -1;
	}

	bfd->cb = tool_accept;
	bfd->data = ts;

	ts->dlci = dlci;
	INIT_LLIST_HEAD(&ts->connections);

	/* qosmocon: a DLCI can have several servers (-s and -N on DLCI 5) */
	ts->next = tool_server_for_dlci[dlci];
	tool_server_for_dlci[dlci] = ts;

	sercomm_register_rx_cb(dlci, hdlc_tool_cb);

	return 0;
}

extern void hdlc_tpudbg_cb(uint8_t dlci, struct msgb *msg);

void parse_debug(const char *str)
{
	while(*str) {
		switch(*str) {
		case 't':
			dnload.dump_tx = 1;
			break;
		case 'r':
			dnload.dump_rx = 1;
			break;
		default:
			printf("Unknown debug flag %c\n", *str);
			abort();
			break;
		}
		str++;
	}
}

/* ===================== qosmocon: the QEMU Calypso ===================== */
#include <signal.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <time.h>
#include <libgen.h>
#include <sys/file.h>
#include <limits.h>
#include <sched.h>
#include <sys/resource.h>

static pid_t qemu_pid = -1;

static void qemu_stop(void)
{
	if (qemu_pid > 0) {
		kill(qemu_pid, SIGTERM);
		qemu_pid = -1;
	}
}

static void qemu_signal(int sig)
{
	qemu_stop();
	signal(sig, SIG_DFL);
	raise(sig);
}

/* QEMU gone: qosmocon has nothing left to serve */
static void qemu_child(int sig)
{
	int st;
	(void)sig;
	if (qemu_pid > 0 && waitpid(qemu_pid, &st, WNOHANG) == qemu_pid) {
		static const char m[] = "qosmocon: QEMU exited\n";
		ssize_t r = write(2, m, sizeof(m) - 1);
		(void)r;
		_exit(1);
	}
}

/* the qemu-system-arm to run: -Q, $QOSMOCON_QEMU, next to qosmocon, PATH */
static const char *qemu_binary(const char *opt, const char *argv0)
{
	static char path[PATH_MAX];
	char self[PATH_MAX];
	ssize_t n;

	if (opt)
		return opt;
	if (getenv("QOSMOCON_QEMU"))
		return getenv("QOSMOCON_QEMU");
	n = readlink("/proc/self/exe", self, sizeof(self) - 1);
	if (n > 0) {
		self[n] = 0;
		/* installed: <bindir>/qemu-system-arm ; build tree: build/qemu-system-arm */
		snprintf(path, sizeof(path), "%s/qemu-system-arm", dirname(self));
		if (access(path, X_OK) == 0)
			return path;
		snprintf(path, sizeof(path), "%s/../../qemu-system-arm", self);
		if (access(path, X_OK) == 0)
			return path;
	}
	(void)argv0;
	return "qemu-system-arm";
}

/* firmware.bin -> firmware.elf, if it exists */
static const char *elf_of(const char *bin)
{
	static char path[PATH_MAX];
	size_t l;

	if (!bin)
		return NULL;
	l = strlen(bin);
	if (l < 4 || strcmp(bin + l - 4, ".bin") || l >= sizeof(path))
		return NULL;
	snprintf(path, sizeof(path), "%.*s.elf", (int)(l - 4), bin);
	return access(path, R_OK) == 0 ? path : NULL;
}

/* Start QEMU, return the modem pty (the "serial0" one) */
static const char *qemu_start(const char *bin, const char *elf, const char *log,
			      const char *pidfile, char **extra, int n_extra)
{
	static char pty[64];
	char *args[64 + n_extra];
	char line[512];
	int a = 0, i, fd;
	FILE *f;
	struct timespec t = { 0, 50 * 1000 * 1000 };

	args[a++] = (char *)bin;
	args[a++] = "-M"; args[a++] = "calypso";
	args[a++] = "-cpu"; args[a++] = getenv("QEMU_CPU") ? getenv("QEMU_CPU") : "arm946";
	args[a++] = "-display"; args[a++] = "none";
	args[a++] = "-parallel"; args[a++] = "none";
	args[a++] = "-serial"; args[a++] = "pty";
	args[a++] = "-serial"; args[a++] = "pty";
	if (elf) {
		args[a++] = "-kernel"; args[a++] = (char *)elf;
	}
	for (i = 0; i < n_extra; i++)
		args[a++] = extra[i];
	args[a] = NULL;

	fd = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		fprintf(stderr, "qosmocon: cannot write %s: %s\n", log, strerror(errno));
		exit(1);
	}
	signal(SIGCHLD, qemu_child);
	qemu_pid = fork();
	if (qemu_pid < 0) {
		perror("qosmocon: fork");
		exit(1);
	}
	if (qemu_pid == 0) {
		prctl(PR_SET_PDEATHSIG, SIGTERM);
		dup2(fd, 1);
		dup2(fd, 2);
		close(fd);
		signal(SIGPIPE, SIG_DFL);
		execvp(bin, args);
		fprintf(stderr, "qosmocon: exec %s: %s\n", bin, strerror(errno));
		_exit(127);
	}
	close(fd);
	atexit(qemu_stop);
	signal(SIGTERM, qemu_signal);
	signal(SIGINT, qemu_signal);
	if (pidfile) {
		f = fopen(pidfile, "w");
		if (f) {
			fprintf(f, "%d\n", qemu_pid);
			fclose(f);
		}
	}
	printf("qosmocon: QEMU pid %d (%s), log %s\n", qemu_pid, bin, log);
	for (i = 0; i < 300; i++) {	/* 15 s */
		f = fopen(log, "r");
		while (f && fgets(line, sizeof(line), f)) {
			char *p = strstr(line, "redirected to /dev/pts/");
			if (p && strstr(line, "(label serial0)")
			    && sscanf(p, "redirected to %63s", pty) == 1) {
				fclose(f);
				printf("qosmocon: modem pty %s\n", pty);
				fflush(stdout);
				return pty;
			}
		}
		if (f)
			fclose(f);
		nanosleep(&t, NULL);
	}
	fprintf(stderr, "qosmocon: QEMU did not publish its modem pty (see %s)\n", log);
	exit(1);
}
/* ====================================================================== */

/* [2026-12-06] The interface Osmocom <-> phone (interface repository, `interface --help`):
 * KEY=VALUE lines of /etc/default/osmo-interface (OSMO_INTERFACE), then of its defaults
 * ($GSM_ROOT/interface/interface.env, OSMO_INTERFACE_DEFAULTS). The environment wins, then the
 * first file: setenv(..., 0). no_rf and dspcon/qosmocon read the same files. */
static int interface_file(const char *path)
{
	char line[512];
	int n = 0;
	FILE *f = fopen(path, "r");

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		char *k = line, *v, *e;

		while (*k == ' ' || *k == '\t')
			k++;
		if (!strncmp(k, "export ", 7))
			k += 7;
		if (!((*k >= 'A' && *k <= 'Z') || (*k >= 'a' && *k <= 'z') || *k == '_'))
			continue;
		v = strchr(k, '=');
		if (!v)
			continue;
		for (e = k; e < v; e++)
			if (!((*e >= 'A' && *e <= 'Z') || (*e >= 'a' && *e <= 'z') ||
			      (*e >= '0' && *e <= '9') || *e == '_'))
				break;
		if (e != v)
			continue;
		*v++ = 0;
		e = v + strcspn(v, "#\r\n");
		while (e > v && (e[-1] == ' ' || e[-1] == '\t'))
			e--;
		*e = 0;
		if (e > v + 1 && (*v == '"' || *v == '\'') && e[-1] == *v) {
			e[-1] = 0;
			v++;
		}
		setenv(k, v, 0);
		n++;
	}
	fclose(f);
	return n;
}

/* [2026-12-07] PERF MODE BY DEFAULT. QEMU (the ARM) runs in lockstep with c54x_exe against an osmo-bts-trx on the wall
 * clock (4.615 ms a frame); at nice 0 the load of the machine delays frames and the speech crackles.
 * qosmocon therefore goes to SCHED_RR before starting it, and QEMU inherits it from the first frame.
 * The settings are the module perf's (osmo-banc-perf, banc-rt): /etc/default/osmo-banc-perf, then
 * the environment. BANC_RT=0: nothing. BANC_RT_PRIO (2): SCHED_RR priority, 0 = none. BANC_RT_NICE
 * (-10): when SCHED_RR is refused (no root, no rtprio). Already real time (chrt, isoler.sh): kept. */
static void perf_rt(void)
{
	int actif = 1, prio = 2, nice_v = -10, pol;
	char l[256];
	const char *e;
	struct sched_param sp;
	FILE *f = fopen("/etc/default/osmo-banc-perf", "r");

	if (f) {
		while (fgets(l, sizeof(l), f)) {
			if (!strncmp(l, "BANC_RT=", 8)) actif = atoi(l + 8) != 0;
			else if (!strncmp(l, "BANC_RT_PRIO=", 13)) prio = atoi(l + 13);
			else if (!strncmp(l, "BANC_RT_NICE=", 13)) nice_v = atoi(l + 13);
		}
		fclose(f);
	}
	if ((e = getenv("BANC_RT")) && *e) actif = atoi(e) != 0;
	if ((e = getenv("BANC_RT_PRIO")) && *e) prio = atoi(e);
	if ((e = getenv("BANC_RT_NICE")) && *e) nice_v = atoi(e);
	if (!actif)
		return;
	pol = sched_getscheduler(0);
	if (pol == SCHED_FIFO || pol == SCHED_RR)
		return;
	if (prio > 49) prio = 49;
	memset(&sp, 0, sizeof(sp));
	sp.sched_priority = prio;
	if (prio > 0 && sched_setscheduler(0, SCHED_RR, &sp) == 0) {
		fprintf(stderr, "qosmocon: perf: SCHED_RR %d (osmo-banc-perf; BANC_RT=0 for none)\n", prio);
		return;
	}
	if (nice_v < 0 && setpriority(PRIO_PROCESS, 0, nice_v) == 0) {
		fprintf(stderr, "qosmocon: perf: nice %d (SCHED_RR refused: root or rtprio)\n", nice_v);
		return;
	}
	fprintf(stderr, "qosmocon: perf: no priority (root or rtprio needed): under load the speech may crackle\n");
}

/* [2026-12-07] THE BENCH PROFILE OF osmo-operator, WHAT QEMU READS (hw/arm/calypso/calypso_trx.c), BY DEFAULT
 * AT EVERY RUN. osmo-operator set it (14-demarrage.sh, /etc/default/osmo-banc of dsp-rom-max.sh, perf.sh);
 * it was lost when the bench was split into dspcon / qosmocon / interface. Same values as
 * environnement/bench.env; the DSP's are in dspcon (c54x_exe), the bridge's in interface.env.
 * A value already given (environment, /etc/default/osmo-interface, interface.env) wins: setenv(.., 0).
 *   LOCKSTEP, STREAM, EVENT_WAKE   QEMU advances a frame only when the DSP has finished the previous one,
 *                                  woken at phase A / ARM EOI (perf.sh)
 *   MONTANT_REQREF=0               IMMEDIATE ASSIGNMENT: BTS reference left as is (« ROM max ») */
static const char *const profil_banc[][2] = {
	{ "CALYPSO_PONT_LOCKSTEP", "1" },
	{ "CALYPSO_BSP_STREAM", "1" },
	{ "CALYPSO_PONT_EVENT_WAKE", "1" },
	{ "MONTANT_REQREF", "0" },
};

static void profil_par_defaut(void)
{
	size_t i;

	for (i = 0; i < sizeof(profil_banc) / sizeof(profil_banc[0]); i++)
		setenv(profil_banc[i][0], profil_banc[i][1], 0);
}

static void interface_load(void)
{
	char def[PATH_MAX];
	const char *l = getenv("OSMO_INTERFACE"), *d = getenv("OSMO_INTERFACE_DEFAULTS");
	const char *root = getenv("GSM_ROOT");

	interface_file(l && *l ? l : "/etc/default/osmo-interface");
	if (!(d && *d)) {
		snprintf(def, sizeof(def), "%s/interface/interface.env", root && *root ? root : "/opt/GSM");
		d = def;
	}
	if (!interface_file(d))
		fprintf(stderr, "interface : %s illisible : réglages par défaut du programme\n", d);
}

/* [2026-12-06] Its role, in yellow, on every start (stderr; plain when not a terminal) */
/* Is someone LISTENING on this unix socket? Read from /proc/net/unix (flag __SO_ACCEPTCON), never
 * by connecting: the one listening would take that for its peer. A file left by a dead process is
 * not a listener. */
static int socket_listened(const char *path)
{
	char line[512];
	size_t n = strlen(path);
	int found = 0;
	FILE *f = fopen("/proc/net/unix", "r");

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		unsigned long flags = 0;
		size_t l = strlen(line);
		const char *p;

		while (l && (line[l - 1] == '\n' || line[l - 1] == ' '))
			line[--l] = 0;
		if (l < n + 1 || strcmp(line + l - n, path) || line[l - n - 1] != ' ')
			continue;
		p = strchr(line, ':');                 /* Num: RefCount Protocol Flags Type St Inode Path */
		if (p && sscanf(p + 1, "%*x %*x %lx", &flags) == 1 && (flags & 0x10000))
			found = 1;
	}
	fclose(f);
	return found;
}

/* ONE emulated phone per /dev/shm: QEMU and the DSP write fixed /dev/shm/calypso_* files, so a second one - even
 * on another socket - breaks the phone already running. A lock held for the life of the process
 * (and of its children). One more phone has its own /dev/shm: sudo interface instance N qosmocon. */
static int shm_lock(void)
{
	int fd = open("/dev/shm/calypso_qosmocon.lock", O_RDWR | O_CREAT, 0666);

	if (fd < 0)
		return 0;                              /* no /dev/shm to protect */
	if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
		close(fd);
		return -1;
	}
	return 0;
}

static void role(const char *texte)
{
	int tty = isatty(2);
	fprintf(stderr, "%s%s%s\n", tty ? "\033[1;33m" : "", texte, tty ? "\033[0m" : "");
}

int main(int argc, char **argv)
{
	int opt, flags, fd;
	uint32_t tmp_load_address = ROMLOAD_ADDRESS;
	const char *serial_dev = "/dev/ttyUSB1";
	const char *layer2_un_path = "/tmp/osmocom_l2";
	const char *loader_un_path = "/tmp/osmocom_loader";
	int n_l2x = 1;		/* qosmocon -N: <layer2_un_path>_1 .. _n */
	/* qosmocon -D: the DSP socket QEMU watches (hot plug), "none": no external DSP */
	const char *dsp_sock = getenv("CALYPSO_DSP_EXTERN") && *getenv("CALYPSO_DSP_EXTERN")
				? getenv("CALYPSO_DSP_EXTERN") : "/tmp/calypso_dsp.sock";
	int i;
	/* qosmocon */
	const char *qemu_opt = NULL, *elf = NULL, *qemu_log = "qemu.log";
	const char *qemu_pidfile = NULL, *pty_file = NULL;
	int serial_given = 0, qemu_only = 0, n_extra = 0;
	int mode_given = 0, beacon_given = 0;	/* [2026-12-06] qosmocon alone: the command of the bench */
	int dl_l1_web = 0;			/* --dl-l1-web: fetch the firmware first */
	static char fw_default[PATH_MAX];
	char **extra = NULL;

	dnload.mode = MODE_C123;
	dnload.beacon_interval = DEFAULT_BEACON_INTERVAL;
	dnload.do_chainload = 0;

	role("qosmocon : le téléphone, côté ARM - QEMU Calypso + chargement du firmware, L1CTL sur les sockets osmocom_l2");
	interface_load();
	profil_par_defaut();
	perf_rt();
	osmo_init_ignore_signals();
	shm_partage();

	/* "+": options first, then file.bin, then -- and the QEMU arguments */
	static const struct option longs[] = {
		{ "dl-l1-web", no_argument, NULL, 'W' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};

	while ((opt = getopt_long(argc, argv, "+d:hl:p:m:cs:N:D:i:vQ:k:L:P:o:n", longs, NULL)) != -1) {
		switch (opt) {
		case 'W':
			dl_l1_web = 1;
			break;
		case 'p':
			serial_dev = optarg;
			serial_given = 1;
			break;
		case 'Q':
			qemu_opt = optarg;
			break;
		case 'k':
			elf = optarg;
			break;
		case 'L':
			qemu_log = optarg;
			break;
		case 'P':
			qemu_pidfile = optarg;
			break;
		case 'o':
			pty_file = optarg;
			break;
		case 'n':
			qemu_only = 1;
			break;
		case 'm':
			mode_given = 1;
			dnload.mode = parse_mode(optarg);
			if (dnload.mode == MODE_INVALID)
				usage(argv[0]);
			break;
		case 's':
			layer2_un_path = optarg;
			break;
		case 'N': {
			char *end;

			n_l2x = strtol(optarg, &end, 10);
			if (!*optarg || *end || n_l2x < 0 || n_l2x > QOSMOCON_L2_MAX) {
				fprintf(stderr, "qosmocon: -N takes a number of sockets "
					"(0..%d), not '%s' (the path is -s)\n",
					QOSMOCON_L2_MAX, optarg);
				exit(2);
			}
			break;
		}
		case 'D':
			dsp_sock = optarg;
			break;
		case 'l':
			loader_un_path = optarg;
			break;
		case 'v':
			version(argv[0]);
			break;
		case 'd':
			parse_debug(optarg);
			break;
		case 'c':
			dnload.do_chainload = 1;
			break;
		case 'i':
			beacon_given = 1;
			dnload.beacon_interval = atoi(optarg) * 1000;
			break;
		case 'h':
		default:
			usage(argv[0]);
			break;
		}
	}

	dnload.filename = NULL;
	if (optind < argc && strcmp(argv[optind - 1], "--") && strcmp(argv[optind], "--"))
		dnload.filename = argv[optind++];
	if (optind < argc && !strcmp(argv[optind], "--"))
		optind++;
	if (optind < argc && (optind == 1 || !strcmp(argv[optind - 1], "--"))) {
		extra = &argv[optind];
		n_extra = argc - optind;
	}

	/* [2026-12-06] qosmocon alone = the command one types on the bench:
	 *   qosmocon -m romload -i 100 $GSM_ROOT/firmware/board/compal_e88/layer1.highram.bin
	 * (QOSMOCON_FIRMWARE: another image). Anything given on the command line wins. */
	if (!serial_given && !qemu_only && !dnload.filename && !elf) {
		const char *fw = getenv("QOSMOCON_FIRMWARE");
		const char *root = getenv("GSM_ROOT");
		char msg[PATH_MAX + 96];

		if (fw && *fw)
			snprintf(fw_default, sizeof(fw_default), "%s", fw);
		else
			snprintf(fw_default, sizeof(fw_default), "%s/firmware/board/compal_e88/layer1.highram.bin",
				 root && *root ? root : "/opt/GSM");
		/* [2026-12-06] --dl-l1-web: the firmware is in no package (not redistributed with the
		 * tools): the user asks for it, it is fetched from the firmware repository, .bin and
		 * .elf, to where the default command looks for it. Paths through the environment. */
		if (dl_l1_web) {
			char elfp[PATH_MAX + 8], msg[PATH_MAX + 96];
			char *dot;

			snprintf(elfp, sizeof(elfp), "%s", fw_default);
			dot = strrchr(elfp, '.');
			if (dot)
				strcpy(dot, ".elf");
			setenv("QOSMOCON_DL_BIN", fw_default, 1);
			setenv("QOSMOCON_DL_ELF", elfp, 1);
			snprintf(msg, sizeof(msg), "qosmocon : --dl-l1-web - firmware pris sur " FW_URL ".bin/.elf -> %s", fw_default);
			role(msg);
			if (system("set -e; mkdir -p \"$(dirname \"$QOSMOCON_DL_BIN\")\"\n"
				   "curl -fsSL --retry 2 -o \"$QOSMOCON_DL_BIN.part\" " FW_URL ".bin\n"
				   "curl -fsSL --retry 2 -o \"$QOSMOCON_DL_ELF.part\" " FW_URL ".elf\n"
				   "mv \"$QOSMOCON_DL_BIN.part\" \"$QOSMOCON_DL_BIN\"; mv \"$QOSMOCON_DL_ELF.part\" \"$QOSMOCON_DL_ELF\"\n") != 0) {
				fprintf(stderr, "qosmocon: --dl-l1-web: download failed (curl, network): " FW_URL ".bin\n");
				exit(1);
			}
			unsetenv("QOSMOCON_DL_BIN"); unsetenv("QOSMOCON_DL_ELF");
			/* [2026-12-07] --dl-l1-web only fetches, then ends: QEMU is not started (it was
			 * started before, and had to be stopped with Ctrl-C). Then: qosmocon. */
			fprintf(stderr, "qosmocon: --dl-l1-web: firmware ready in %s (.bin and .elf). Now: qosmocon\n", fw_default);
			exit(0);
		}
		if (access(fw_default, R_OK) != 0) {
			fprintf(stderr, "qosmocon: no file.bin given and the bench firmware is not there: %s\n"
				"  give the image: qosmocon [-k firmware.elf] file.bin (-k: the -kernel of QEMU,\n"
				"  default file.bin with .elf), or QOSMOCON_FIRMWARE, or let qosmocon fetch it:\n"
				"  qosmocon --dl-l1-web   (" FW_URL ".bin and .elf)\n"
				"  (qosmocon -h; https://github.com/bbaranoff/firmware)\n", fw_default);
			exit(2);
		}
		dnload.filename = fw_default;
		if (!mode_given)
			dnload.mode = MODE_ROMLOAD;
		if (!beacon_given)
			dnload.beacon_interval = 100 * 1000;
		snprintf(msg, sizeof(msg), "qosmocon : commande par défaut - qosmocon%s%s %s",
			 mode_given ? "" : " -m romload", beacon_given ? "" : " -i 100", fw_default);
		role(msg);
	}
	if (socket_listened(layer2_un_path) || (!serial_given && shm_lock() < 0)) {
		fprintf(stderr, "qosmocon: a phone already runs here (%s, or the lock /dev/shm/calypso_qosmocon.lock): stop it first.\n"
			"          One more phone has its own /dev/shm: sudo interface instance N qosmocon\n",
			layer2_un_path);
		exit(1);
	}
	if (!serial_given) {
		if (!elf && !qemu_only)
			elf = elf_of(dnload.filename);
		if (!elf && !qemu_only) {
			fprintf(stderr, "qosmocon: no -kernel for QEMU: give -k file.elf "
				"(or -p /dev/ttyXXX for a real phone)\n");
			exit(2);
		}
		/* the DSP, taken hot by QEMU (calypso_trx.c pont_watch): present now or later */
		setenv("CALYPSO_DSP_EXTERN", dsp_sock, 1);
		if (strcmp(dsp_sock, "none")) {
			char msg[160];

			/* [2026-12-06] the pacing of run.sh (MODE=dsp): QEMU advances a frame only
			 * once the DSP has finished the previous one (LOCKSTEP) and gives it one
			 * burst per frame (STREAM). Without them the DSP does not follow: frames
			 * skipped, TOA never settles. Fallback when the interface does not set them. */
			setenv("CALYPSO_PONT_LOCKSTEP", "1", 0);
			setenv("CALYPSO_BSP_STREAM", "1", 0);
			snprintf(msg, sizeof(msg), "qosmocon : DSP pris à chaud sur %s "
				 "(dspcon avant ou après ; il vient, part, revient : le firmware redémarre)",
				 dsp_sock);
			role(msg);
			snprintf(msg, sizeof(msg), "qosmocon : cadencement LOCKSTEP=%s STREAM=%s",
				 getenv("CALYPSO_PONT_LOCKSTEP"), getenv("CALYPSO_BSP_STREAM"));
			role(msg);
		} else {
			role("qosmocon : sans DSP externe (-D none) - couche 1 gr-gsm de QEMU");
		}
		serial_dev = qemu_start(qemu_binary(qemu_opt, argv[0]), elf, qemu_log,
					qemu_pidfile, extra, n_extra);
	} else if (n_extra) {
		fprintf(stderr, "qosmocon: QEMU arguments without QEMU (-p given)\n");
		exit(2);
	}
	if (pty_file) {
		FILE *f = fopen(pty_file, "w");
		if (f) {
			fprintf(f, "%s\n", serial_dev);
			fclose(f);
		}
	}
	if (qemu_only) {
		/* QEMU only: stay its supervisor, SIGTERM stops it */
		for (;;)
			pause();
	}

	fd = osmo_serial_init(serial_dev, MODEM_BAUDRATE);
	if (fd < 0) {
		fprintf(stderr, "Cannot open serial device %s\n", serial_dev);
		exit(1);
	}

	osmo_fd_setup(&dnload.serial_fd, fd, OSMO_FD_READ, serial_read, NULL, 0);
	if (osmo_fd_register(&dnload.serial_fd) != 0) {
		fprintf(stderr, "Failed to register the serial.\n");
		exit(1);
	}

	/* Set serial socket to non-blocking mode of operation */
	flags = fcntl(dnload.serial_fd.fd, F_GETFL);
	flags |= O_NONBLOCK;
	fcntl(dnload.serial_fd.fd, F_SETFL, flags);

	/* initialize the HDLC layer */
	sercomm_init();
	sercomm_register_rx_cb(SC_DLCI_CONSOLE, hdlc_console_cb);
	sercomm_register_rx_cb(SC_DLCI_DEBUG, hdlc_tpudbg_cb);

	/* unix domain socket handling */
	if (register_tool_server(&dnload.layer2_server, layer2_un_path,
				 SC_DLCI_L1A_L23) != 0)
		exit(1);
	dnload.layer2_server.kc_filter = 1;

	/* qosmocon: more L1CTL sockets on DLCI 5: <-s path>_1 .. _n */
	for (i = 0; i < n_l2x; i++) {
		char path[sizeof(((struct sockaddr_un *)0)->sun_path)];

		snprintf(path, sizeof(path), "%s_%d", layer2_un_path, i + 1);
		if (register_tool_server(&dnload.layer2x_server[i], path,
					 SC_DLCI_L1A_L23) != 0)
			exit(1);
	}

	if (register_tool_server(&dnload.loader_server, loader_un_path,
				 SC_DLCI_LOADER) != 0)
		exit(1);

	/* if in romload mode, start our beacon timer */
	if (dnload.mode == MODE_ROMLOAD) {
		tmp_load_address = ROMLOAD_ADDRESS;
		osmo_serial_set_baudrate(dnload.serial_fd.fd, ROMLOAD_INIT_BAUDRATE);
		tick_timer.cb = &beacon_timer_cb;
		tick_timer.data = &tick_timer;
		osmo_timer_schedule(&tick_timer, 0, dnload.beacon_interval);
	}
	else if (dnload.mode == MODE_MTK) {
		tmp_load_address = MTK_ADDRESS;
		osmo_serial_set_baudrate(dnload.serial_fd.fd, MTK_INIT_BAUDRATE);
		tick_timer.cb = &mtk_timer_cb;
		tick_timer.data = &tick_timer;
		osmo_timer_schedule(&tick_timer, 0, dnload.beacon_interval);
	}

	dnload.load_address[0] = (tmp_load_address >> 24) & 0xff;
	dnload.load_address[1] = (tmp_load_address >> 16) & 0xff;
	dnload.load_address[2] = (tmp_load_address >> 8) & 0xff;
	dnload.load_address[3] = tmp_load_address & 0xff;

	while (1) {
		if (osmo_select_main(0) < 0)
			break;
	}

	close(dnload.serial_fd.fd);

	exit(0);
}
