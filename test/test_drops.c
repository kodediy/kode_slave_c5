/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_drops.c
 * @brief The count of packets thrown away: every one is counted, and the task
 *        that tells the host is asked once for as many as came meanwhile.
 */
#include <assert.h>
#include <stdio.h>

#include "../main/kode_drops.h"

int main(void)
{
    kode_drops_t d = KODE_DROPS_INIT;

    /* Nothing thrown away yet. */
    assert(kode_drops_take(&d) == 0U);

    /* The first one asks for the task, the next ones find it asked. */
    assert(kode_drops_add(&d));
    assert(!kode_drops_add(&d));
    assert(!kode_drops_add(&d));

    /* The task reads all of them, and the count stays: it is a total. */
    assert(kode_drops_take(&d) == 3U);
    assert(kode_drops_take(&d) == 3U);

    /* Once told, a new one asks again. */
    assert(kode_drops_add(&d));
    assert(!kode_drops_add(&d));

    /* Nobody could be asked: the next one tries again, and none is lost. */
    kode_drops_unasked(&d);
    assert(kode_drops_add(&d));
    assert(kode_drops_take(&d) == 6U);

    puts("drops: ok");
    return 0;
}
