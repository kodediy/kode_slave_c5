/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file kode_slot.c
 * @brief The number an otadata entry carries: plain arithmetic, no hardware.
 */
#include "kode_slot.h"

/** @brief The highest number there is: the next one is an erased entry's. */
#define KODE_SLOT_SEQ_MAX 0xFFFFFFFEU

uint32_t kode_slot_seq(uint32_t top, uint32_t slot, uint32_t slots)
{
    uint32_t seq = KODE_SLOT_SEQ_NONE;

    if ( slot < slots )
    {
        /* How far past the next number the slot's one is. */
        uint32_t const past = ((slot + slots) - (top % slots)) % slots;

        if ( (top < KODE_SLOT_SEQ_MAX) && (past < (KODE_SLOT_SEQ_MAX - top)) )
        {
            seq = top + 1U + past;
        }
    }
    return seq;
}
