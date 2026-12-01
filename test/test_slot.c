/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_slot.c
 * @brief The number that makes the bootloader choose the other slot: it is
 *        higher than every number written, and it names that slot.
 */
#include <assert.h>
#include <stdio.h>

#include "../main/kode_slot.h"

/** @brief The slot the bootloader reads in a number, as IDF does. */
static uint32_t slot_of(uint32_t seq, uint32_t slots)
{
    return (seq - 1U) % slots;
}

int main(void)
{
    /* Nothing written yet: the first number of each slot. */
    assert(kode_slot_seq(0U, 0U, 2U) == 1U);
    assert(kode_slot_seq(0U, 1U, 2U) == 2U);

    /* One more when the next number is that slot's, two when it is not. */
    assert(kode_slot_seq(1U, 1U, 2U) == 2U);
    assert(kode_slot_seq(1U, 0U, 2U) == 3U);
    assert(kode_slot_seq(2U, 0U, 2U) == 3U);
    assert(kode_slot_seq(2U, 1U, 2U) == 4U);

    /* Whatever was written, the answer is higher, names the slot and skips none. */
    for (uint32_t slots = 2U; slots <= 4U; slots++) {
        for (uint32_t top = 0U; top < 64U; top++) {
            for (uint32_t slot = 0U; slot < slots; slot++) {
                uint32_t const seq = kode_slot_seq(top, slot, slots);

                assert(seq > top);
                assert(seq <= top + slots);
                assert(slot_of(seq, slots) == slot);
            }
        }
    }

    /* A slot that does not exist, a table with no slots and a number that has
     * no higher one: no answer. 0xFFFFFFFF is an erased entry to the bootloader. */
    assert(kode_slot_seq(0U, 2U, 2U) == KODE_SLOT_SEQ_NONE);
    assert(kode_slot_seq(0U, 0U, 0U) == KODE_SLOT_SEQ_NONE);
    assert(kode_slot_seq(0xFFFFFFFEU, 0U, 2U) == KODE_SLOT_SEQ_NONE);
    assert(kode_slot_seq(0xFFFFFFFDU, 0U, 2U) == KODE_SLOT_SEQ_NONE);
    assert(kode_slot_seq(0xFFFFFFFDU, 1U, 2U) == 0xFFFFFFFEU);

    puts("slot: ok");
    return 0;
}
