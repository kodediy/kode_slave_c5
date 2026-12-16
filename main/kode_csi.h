/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file kode_csi.h
 * @brief The channel-state service (KODE_SVC_CSI): on the host's request the
 *        C5 measures the channel of every frame the joined network's AP sends
 *        it (and, if asked, the ACKs to its own frames) and sends the amplitude
 *        of each subcarrier back in batches (kode_wire.h). Receive only; it
 *        never touches the station.
 */
#ifndef KODE_CSI_H_
#define KODE_CSI_H_

#define KODE_CSI_PERIOD_MS  100U  /**< One batch at most per period, and only when a record was kept in it. */
#define KODE_CSI_QUEUE_LEN  24U   /**< Records waiting for the task, at most.                                */

/**
 * @brief Register the service's handler. Creates nothing: the queue, the lock
 *        and the task appear on the first START, and CSI is never on before one.
 *
 * Called beside the other services' init functions, before kode_svc_init().
 */
void kode_csi_init(void);

/**
 * @brief Stop measuring: CSI off, nothing queued, nothing sent after this
 *        returns. Safe when the service never started.
 */
void kode_csi_stop(void);

#endif /* KODE_CSI_H_ */
