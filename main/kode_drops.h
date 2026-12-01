/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file kode_drops.h
 * @brief The packets between the host and this chip that were thrown away,
 *        and whether the task that tells the host has been asked. Plain data,
 *        so it runs on the host (test/test_drops.c).
 *
 * Packets are thrown away on several tasks and told by one, so both fields
 * are atomic.
 */
#ifndef KODE_DROPS_H_
#define KODE_DROPS_H_

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

/** @brief The count and its notice. KODE_DROPS_INIT is none thrown away. */
typedef struct {
    atomic_uint_least32_t total;   /**< Thrown away since boot.              */
    atomic_bool           asked;   /**< The task was asked and has not read. */
} kode_drops_t;

/** @brief None thrown away, nobody asked. */
#define KODE_DROPS_INIT { 0U, false }

/**
 * @brief Count one packet thrown away.
 * @param d The count.
 * @return true when the task has to be asked; false when it already is, and
 *         this packet goes in what it reads.
 */
bool kode_drops_add(kode_drops_t *d);

/**
 * @brief The task could not be asked: the next packet tries again.
 * @param d The count.
 */
void kode_drops_unasked(kode_drops_t *d);

/**
 * @brief Read the count, in the task that tells the host.
 * @param d The count.
 * @return Packets thrown away since boot.
 */
uint32_t kode_drops_take(kode_drops_t *d);

#endif /* KODE_DROPS_H_ */
