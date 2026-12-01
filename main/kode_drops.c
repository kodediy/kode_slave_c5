/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file kode_drops.c
 * @brief The packets thrown away: plain data, no hardware.
 */
#include "kode_drops.h"

bool kode_drops_add(kode_drops_t *d)
{
    (void)atomic_fetch_add(&d->total, 1U);
    return !atomic_exchange(&d->asked, true);
}

void kode_drops_unasked(kode_drops_t *d)
{
    atomic_store(&d->asked, false);
}

uint32_t kode_drops_take(kode_drops_t *d)
{
    /* Before the count is read: a packet thrown away in between asks again. */
    atomic_store(&d->asked, false);
    return (uint32_t)atomic_load(&d->total);
}
