/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file kode_slot.h
 * @brief The number an otadata entry carries, which names the slot the
 *        bootloader boots. Plain arithmetic, so it runs on the host
 *        (test/test_slot.c).
 *
 * The bootloader takes the entry with the highest number and boots slot
 * (number - 1) modulo the slots of the table.
 */
#ifndef KODE_SLOT_H_
#define KODE_SLOT_H_

#include <stdint.h>

/** @brief No number: the bootloader reads 0 as no slot of the table. */
#define KODE_SLOT_SEQ_NONE 0U

/**
 * @brief The lowest number above @p top that makes the bootloader boot @p slot.
 * @param top   The highest number written; 0 when there is none.
 * @param slot  The slot to boot, from 0.
 * @param slots Slots in the partition table.
 * @return The number, or KODE_SLOT_SEQ_NONE when the table has no such slot or
 *         no number is left above @p top.
 */
uint32_t kode_slot_seq(uint32_t top, uint32_t slot, uint32_t slots);

#endif /* KODE_SLOT_H_ */
