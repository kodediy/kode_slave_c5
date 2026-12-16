/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file kode_csi.c
 * @brief The channel-state service (KODE_SVC_CSI).
 *
 * While the host asks, the radio reports the channel state (CSI) of the frames
 * it receives. Only the L-LTF is asked for, at 8 bits a component, so every
 * report has the same 64 subcarriers whatever the network sends: a beacon, a
 * data frame, an ACK. A report counts only when it comes from the network the
 * station is joined to (its BSSID), or is an ACK to the station's own frames
 * when the host asked for those. Each kept report becomes one record: the
 * amplitude of each subcarrier, from -32 to 31, plus the signal and noise
 * levels and the C5's clock. Records leave in batches every 100 ms.
 *
 * At boot the service only registers its handler: CSI stays off, nothing is
 * allocated, and the boot is the one kode_c5 always had. It never connects,
 * disconnects, scans or transmits.
 */
#include "kode_csi.h"

#include <stdbool.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "esp_hosted_peer_data.h"
#include "kode_svc.h"
#include "kode_wire.h"

#define TAG "kode_csi"

#define KC_TASK_STACK    4096U  /**< Bytes of the task that sends the batches.  */
#define KC_TASK_PRIO     5U     /**< FreeRTOS priority, below the Wi-Fi task's. */
#define KC_ACK_BYTES     14U    /**< An ACK on the air, check sequence included.        */
#define KC_LLTF53_PAIRS  53U    /**< This radio's L-LTF: subcarriers -26..26 in a row.  */
#define KC_LLTF53_FIRST  6U     /**< Where subcarrier -26 goes in a record (-32 is 0).  */
#define KC_BATCH_ALL_LEN (sizeof(kode_hdr_t) + sizeof(kode_csi_batch_t) \
                          + (KODE_CSI_BATCH_MAX * sizeof(kode_csi_rec_t)))

static QueueHandle_t     s_queue;   /* records from the callback to the task      */
static SemaphoreHandle_t s_lock;    /* held while a batch is sent, and by STOP    */
static TaskHandle_t      s_task;    /* sends the batches; made by the first START */
static volatile bool     s_on;      /* CSI is on and batches may go out           */
static uint8_t           s_why;     /* KODE_CSI_WHY_* of the last refusal         */
static bool              s_len_said; /* the first report's length was logged      */

/* Written by START (s_lock held, CSI off) and read by the callback. */
static uint8_t           s_bssid[6];
static bool              s_acks;
static int64_t           s_gap_us;  /* shortest time between two kept records    */

/* The callback's own state, on the Wi-Fi task: the rate is capped per kind. */
static int64_t           s_last_us[2];
static volatile uint32_t s_other;     /* reports from another sender since START */
static volatile uint16_t s_last_len;  /* bytes of the last report kept           */
static volatile uint8_t  s_zero_mac;  /* the last report kept had no sender      */

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static uint32_t     s_heard;   /* reports since START, kept or not */
static uint32_t     s_kept;    /* records sent since START          */

/** @brief Integer square root, for |H| of two int8 components (at most 181). */
static uint8_t isqrt16(uint32_t v)
{
    uint32_t r = 0U;
    uint32_t bit = 1UL << 14;

    while ( bit > v )
    {
        bit >>= 2;
    }
    while ( 0U != bit )
    {
        if ( v >= (r + bit) )
        {
            v -= r + bit;
            r = (r >> 1) + bit;
        }
        else
        {
            r >>= 1;
        }
        bit >>= 2;
    }
    return (uint8_t)((r > 255U) ? 255U : r);
}

/** @brief Whether six bytes are all zero: the sender of an ACK, which has none. */
static bool mac_is_zero(const uint8_t *mac)
{
    return (0U == (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]));
}

/**
 * @brief The CSI callback, on the Wi-Fi task: keep the report or drop it,
 *        build the record, queue it without waiting.
 */
static void on_csi(void *ctx, wifi_csi_info_t *info)
{
    kode_csi_rec_t rec;
    uint8_t        kind;

    (void)ctx;
    if ( (!s_on) || (NULL == info) || (NULL == info->buf) )
    {
        return;
    }
    portENTER_CRITICAL(&s_mux);
    s_heard++;
    portEXIT_CRITICAL(&s_mux);

    if ( 0 == memcmp(info->mac, s_bssid, sizeof(s_bssid)) )
    {
        kind = KODE_CSI_KIND_NET;
    }
    else if ( s_acks && (mac_is_zero(info->mac) || (KC_ACK_BYTES == info->rx_ctrl.sig_len)) )
    {
        kind = KODE_CSI_KIND_ACK;
    }
    else
    {
        s_other++;
        return;   /* another network's frame, or a neighbour's */
    }
    /* Two shapes are understood: this radio's L-LTF, 53 subcarriers in a row
     * from -26 to 26, and the classic 64, 0..31 then -32..-1. Anything else is
     * another training field, and the host is told its length. */
    size_t const pairs = (size_t)info->len / 2U;
    if ( (KC_LLTF53_PAIRS != pairs) && ((size_t)KODE_CSI_SC != pairs) )
    {
        s_other++;
        s_last_len = info->len;
        return;
    }
    if ( !s_len_said )
    {
        /* Once, for whoever reads the C5's log: the L-LTF in 8 bits is 128. */
        s_len_said = true;
        ESP_EARLY_LOGI(TAG, "first report: %u bytes, first word %s", (unsigned)info->len,
                       info->first_word_invalid ? "invalid" : "valid");
    }

    int64_t const now = esp_timer_get_time();
    if ( (now - s_last_us[kind]) < s_gap_us )
    {
        return;   /* faster than the host asked for */
    }
    s_last_us[kind] = now;
    s_last_len = info->len;
    s_zero_mac = mac_is_zero(info->mac) ? 1U : 0U;

    (void)memset(&rec, 0, sizeof(rec));
    rec.ms    = (uint32_t)(now / 1000);
    rec.rssi  = (int8_t)info->rx_ctrl.rssi;
    rec.noise = (int8_t)info->rx_ctrl.noise_floor;
    rec.kind  = kind;
    rec.fmt   = (uint8_t)(info->rx_ctrl.cur_bb_format & KODE_CSI_FMT_MASK);
    if ( (0U != info->rx_ctrl.rx_state) || (0U != info->rx_ctrl.rxend_state) )
    {
        rec.fmt |= KODE_CSI_FMT_RX_ERROR;
    }
    if ( 0U == info->rx_ctrl.rx_channel_estimate_info_vld )
    {
        rec.fmt |= KODE_CSI_FMT_NOT_VALID;
    }

    /* The record holds -32..31: index i of the record is subcarrier i-32.
     * Each entry of the buffer is the imaginary part and then the real one. */
    for ( size_t k = 0U; k < pairs; k++ )
    {
        if ( info->first_word_invalid && (k < 2U) )
        {
            continue;   /* the first four bytes are not a measurement */
        }
        int32_t const im = (int32_t)info->buf[2U * k];
        int32_t const re = (int32_t)info->buf[(2U * k) + 1U];
        size_t const  at = (KC_LLTF53_PAIRS == pairs) ? (k + KC_LLTF53_FIRST)
                                                      : ((k + (KODE_CSI_SC / 2U)) % KODE_CSI_SC);
        rec.amp[at] = isqrt16((uint32_t)((im * im) + (re * re)));
    }
    (void)xQueueSend(s_queue, &rec, 0);
}

/** @brief The station's network: its BSSID and channel, if joined. */
static esp_err_t station_probe(uint8_t bssid[6], uint8_t *channel)
{
    wifi_ap_record_t ap;
    esp_err_t const  err = esp_wifi_sta_get_ap_info(&ap);

    *channel = 0U;
    if ( ESP_OK == err )
    {
        (void)memcpy(bssid, ap.bssid, 6U);
        *channel = ap.primary;
    }
    return err;
}

static bool wifi_is_off(esp_err_t err)
{
    return (ESP_ERR_WIFI_NOT_INIT == err) || (ESP_ERR_WIFI_NOT_STARTED == err);
}

/** @brief Write the answer's payload: the state as it is now. */
static void fill_state(uint8_t *out, uint16_t *out_len)
{
    kode_csi_state_t s;
    uint8_t          bssid[6];
    uint8_t          ch = 0U;

    (void)memset(&s, 0, sizeof(s));
    s.on = s_on ? 1U : 0U;
    if ( ESP_OK == station_probe(bssid, &ch) )
    {
        s.joined  = 1U;
        s.channel = ch;
    }
    s.why = s_why;
    portENTER_CRITICAL(&s_mux);
    s.heard = s_heard;
    portEXIT_CRITICAL(&s_mux);
    (void)memcpy(out, &s, sizeof(s));
    *out_len = (uint16_t)sizeof(s);
}

static uint8_t reply(uint8_t status, uint8_t why, uint8_t *out, uint16_t *out_len)
{
    s_why = why;
    fill_state(out, out_len);
    return status;
}

/** @brief Stop, with s_lock held. */
static void stop_locked(void)
{
    s_on = false;
    (void)esp_wifi_set_csi(false);
    if ( NULL != s_queue )
    {
        (void)xQueueReset(s_queue);
    }
}

void kode_csi_stop(void)
{
    if ( NULL != s_lock )
    {
        (void)xSemaphoreTake(s_lock, portMAX_DELAY);
        stop_locked();
        (void)xSemaphoreGive(s_lock);
    }
}

/**
 * @brief Send one period's batch if it kept a record. Task context.
 *
 * A period that finds Wi-Fi stopped under the service turns it off and sends
 * nothing; nothing is re-armed by itself. A station that left its network is
 * not an error: no report matches, and the service waits for it to come back
 * (to the same BSSID).
 */
static void send_period(void)
{
    static uint8_t   msg[KC_BATCH_ALL_LEN];
    kode_csi_batch_t batch;
    uint8_t          bssid[6];
    uint8_t          ch = 0U;
    uint8_t          n = 0U;
    size_t const     first = sizeof(kode_hdr_t) + sizeof(batch);

    (void)xSemaphoreTake(s_lock, portMAX_DELAY);
    esp_err_t const err = station_probe(bssid, &ch);
    if ( s_on && wifi_is_off(err) )
    {
        ESP_LOGI(TAG, "Wi-Fi stopped under the service; it is off");
        s_why = KODE_CSI_WHY_WIFI_OFF;
        stop_locked();
    }
    if ( s_on )
    {
        while ( (KODE_CSI_BATCH_MAX > n)
                && (pdTRUE == xQueueReceive(s_queue, &msg[first + ((size_t)n * sizeof(kode_csi_rec_t))], 0)) )
        {
            n++;
        }
        if ( 0U < n )
        {
            (void)memset(&batch, 0, sizeof(batch));
            batch.count   = n;
            batch.channel = ch;
            batch.sc      = (uint8_t)KODE_CSI_SC;
            portENTER_CRITICAL(&s_mux);
            s_kept       += n;
            batch.heard   = s_heard;
            batch.kept    = s_kept;
            portEXIT_CRITICAL(&s_mux);
            batch.other    = s_other;
            batch.last_len = s_last_len;
            batch.zero_mac = s_zero_mac;

            uint16_t const pay = (uint16_t)(sizeof(batch) + ((size_t)n * sizeof(kode_csi_rec_t)));
            kode_hdr_t const h = { KODE_WIRE_VERSION, KODE_SVC_CSI, KODE_CSI_EVT_BATCH,
                                   0U, KODE_ST_OK, 0U, pay };
            (void)memcpy(msg, &h, sizeof(h));
            (void)memcpy(&msg[sizeof(h)], &batch, sizeof(batch));
            (void)esp_hosted_send_custom_data(KODE_MSG_RSP, msg, sizeof(h) + (size_t)pay);
        }
    }
    (void)xSemaphoreGive(s_lock);
}

static void csi_task(void *arg)
{
    (void)arg;
    for ( ;; )
    {
        if ( s_on )
        {
            vTaskDelay(pdMS_TO_TICKS(KODE_CSI_PERIOD_MS));
            send_period();
        }
        else
        {
            (void)ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        }
    }
}

static bool resources_ensure(void)
{
    if ( NULL != s_task )
    {
        return true;
    }
    s_queue = xQueueCreate(KODE_CSI_QUEUE_LEN, sizeof(kode_csi_rec_t));
    s_lock  = xSemaphoreCreateMutex();
    if ( (NULL != s_queue) && (NULL != s_lock)
        && (pdPASS == xTaskCreate(&csi_task, "kode_csi", KC_TASK_STACK, NULL, KC_TASK_PRIO, &s_task)) )
    {
        return true;
    }
    if ( NULL != s_queue )
    {
        vQueueDelete(s_queue);
        s_queue = NULL;
    }
    if ( NULL != s_lock )
    {
        vSemaphoreDelete(s_lock);
        s_lock = NULL;
    }
    s_task = NULL;
    return false;
}

/** @brief Configure and switch CSI on, with s_lock held. */
static bool csi_on(void)
{
    wifi_csi_config_t cfg;
    esp_err_t         err;

    (void)memset(&cfg, 0, sizeof(cfg));
    /* Every kind of frame is measured, and of each one the L-LTF: the legacy
     * preamble is the same 53 subcarriers whatever follows it, and it is never
     * beamformed. Without the HT/VHT/HE bits only the 11g frames are measured,
     * and a router sends very few of those. */
    cfg.enable                   = 1U;
    cfg.acquire_csi_legacy       = 1U;
    cfg.acquire_csi_force_lltf   = 1U;
    cfg.acquire_csi_ht20         = 1U;
    cfg.acquire_csi_ht40         = 1U;
    cfg.acquire_csi_vht          = 1U;
    cfg.acquire_csi_su           = 1U;
    cfg.acquire_csi_mu           = 1U;
    cfg.acquire_csi_dcm          = 1U;
    cfg.acquire_csi_beamformed   = 1U;
    cfg.acquire_csi_he_stbc_mode = 2U;
    cfg.val_scale_cfg            = 0U;
    cfg.dump_ack_en            = s_acks ? 1U : 0U;
    cfg.lltf_bit_mode          = 1U;   /* 8 bits a component */

    err = esp_wifi_set_csi_config(&cfg);
    if ( ESP_OK == err )
    {
        err = esp_wifi_set_csi_rx_cb(&on_csi, NULL);
    }
    if ( ESP_OK == err )
    {
        s_last_us[0] = 0;
        s_last_us[1] = 0;
        s_other      = 0U;
        portENTER_CRITICAL(&s_mux);
        s_heard = 0U;
        s_kept  = 0U;
        portEXIT_CRITICAL(&s_mux);
        (void)xQueueReset(s_queue);
        s_on = true;   /* before the radio starts calling back */
        err = esp_wifi_set_csi(true);
        if ( ESP_OK != err )
        {
            s_on = false;
        }
    }
    if ( ESP_OK != err )
    {
        ESP_LOGW(TAG, "CSI would not start: %s", esp_err_to_name(err));
        stop_locked();
        return false;
    }
    (void)xTaskNotifyGive(s_task);
    return true;
}

static uint8_t op_start(const uint8_t *req, uint16_t len, uint8_t *out, uint16_t *out_len)
{
    kode_csi_start_t start;
    uint8_t          bssid[6];
    uint8_t          ch = 0U;
    bool             ok;

    if ( sizeof(start) != len )
    {
        return reply(KODE_ST_BAD_REQUEST, s_why, out, out_len);
    }
    (void)memcpy(&start, req, sizeof(start));
    if ( KODE_CSI_RATE_MAX < start.rate_hz )
    {
        return reply(KODE_ST_BAD_REQUEST, s_why, out, out_len);
    }
    esp_err_t const err = station_probe(bssid, &ch);
    if ( wifi_is_off(err) )
    {
        kode_csi_stop();
        return reply(KODE_ST_REFUSED, KODE_CSI_WHY_WIFI_OFF, out, out_len);
    }
    if ( ESP_OK != err )
    {
        kode_csi_stop();
        return reply(KODE_ST_REFUSED, KODE_CSI_WHY_NOT_JOINED, out, out_len);
    }
    if ( !resources_ensure() )
    {
        return reply(KODE_ST_REFUSED, KODE_CSI_WHY_MEMORY, out, out_len);
    }

    uint8_t const rate = (0U == start.rate_hz) ? (uint8_t)KODE_CSI_RATE_DEF : start.rate_hz;

    (void)xSemaphoreTake(s_lock, portMAX_DELAY);
    stop_locked();   /* a START while on restarts with the new settings */
    (void)memcpy(s_bssid, bssid, sizeof(s_bssid));
    s_acks   = (0U != (start.flags & KODE_CSI_F_ACKS));
    s_gap_us = (int64_t)(1000000 / (int32_t)rate) - 500;   /* a little slack for jitter */
    ok = csi_on();
    (void)xSemaphoreGive(s_lock);

    if ( ok )
    {
        ESP_LOGI(TAG, "measuring: channel %u, %u/s, acks %s", (unsigned)ch, (unsigned)rate,
                 s_acks ? "on" : "off");
        return reply(KODE_ST_OK, KODE_CSI_WHY_NONE, out, out_len);
    }
    return reply(KODE_ST_REFUSED, KODE_CSI_WHY_RADIO, out, out_len);
}

/** @brief KODE_SVC_CSI's handler (kode_svc.h). */
static uint8_t csi_handle(uint8_t op, const uint8_t *req, uint16_t len,
                          uint8_t *out, uint16_t *out_len)
{
    uint8_t st;

    *out_len = 0U;
    if ( KODE_CSI_START == op )
    {
        st = op_start(req, len, out, out_len);
    }
    else if ( (KODE_CSI_STOP == op) && (0U == len) )
    {
        kode_csi_stop();
        ESP_LOGI(TAG, "stopped");
        st = reply(KODE_ST_OK, KODE_CSI_WHY_NONE, out, out_len);
    }
    else if ( (KODE_CSI_STATE == op) && (0U == len) )
    {
        st = reply(KODE_ST_OK, s_why, out, out_len);
    }
    else
    {
        st = reply(KODE_ST_BAD_REQUEST, s_why, out, out_len);
    }
    return st;
}

void kode_csi_init(void)
{
    s_why = KODE_CSI_WHY_NONE;
    kode_svc_register(KODE_SVC_CSI, &csi_handle);
}
