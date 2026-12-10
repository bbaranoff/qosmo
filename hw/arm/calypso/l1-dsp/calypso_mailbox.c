/*
 * Code written with the support of Osmocom's work (osmocom-bb, libosmocore).
 * Not affiliated with or endorsed by Osmocom.
 */
/*
 * calypso_mailbox.c - default data-memory access hook: off.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include "calypso_mailbox.h"

int calypso_mbx_actif = 0;

void calypso_mbx_evt(CalypsoMbxSens sens, uint16_t mot, uint16_t val,
                     uint16_t avant, uint32_t ctx, uint32_t fn, uint32_t insn)
{
}
