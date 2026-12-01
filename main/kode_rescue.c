/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file kode_rescue.c
 * @brief A closed image on an open chip hands the boot back to the image that
 *        was there before it.
 *
 * An open chip takes a closed image over the link - it checks no signature -
 * and its bootloader has no rollback, while IDF's own start stops a closed
 * image on a chip without flash encryption. This runs before that stop, which
 * also keeps the closed image's start from burning an eFuse of that chip.
 */
#include "sdkconfig.h"

#if CONFIG_SECURE_FLASH_ENC_ENABLED

#include <string.h>

#include "bootloader_common.h"
#include "esp_app_format.h"
#include "esp_efuse.h"
#include "esp_flash_encrypt.h"
#include "esp_flash_partitions.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_private/startup_internal.h"
#include "esp_system.h"
#include "kode_slot.h"

static const char TAG[] = "kode_rescue";

#define RESCUE_PRIORITY 139   /**< After the flash is up (130), before IDF's eFuse checks (140). */
#define RESCUE_ENTRIES  2U    /**< Entries of otadata, one in each sector. */

/** @brief Does @p part hold an image? Its first byte says so. */
static bool rescue_has_image(const esp_partition_t *part)
{
    uint8_t magic = 0U;

    return (ESP_OK == esp_partition_read(part, 0U, &magic, sizeof(magic)))
        && (ESP_IMAGE_HEADER_MAGIC == magic);
}

/**
 * @brief Make the bootloader boot @p other from the next start on.
 *
 * Written by hand: esp_ota_set_boot_partition() of a closed image wants a
 * signature on the other one. The entry in force is not touched, so a power
 * cut in between leaves it as it was and the next start tries again.
 *
 * @param other The slot to boot.
 * @return ESP_OK when it was written.
 */
static esp_err_t rescue_boot(const esp_partition_t *other)
{
    const esp_partition_t *const data =
        esp_partition_find_first(ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_OTA, NULL);
    esp_ota_select_entry_t entries[RESCUE_ENTRIES];
    esp_err_t err = ESP_ERR_NOT_FOUND;

    if ( NULL != data )
    {
        err = ESP_OK;
        for ( uint32_t i = 0U; (ESP_OK == err) && (i < RESCUE_ENTRIES); i++ )
        {
            err = esp_partition_read(data, i * data->erase_size, &entries[i], sizeof(entries[i]));
        }
    }
    if ( ESP_OK == err )
    {
        int const active = bootloader_common_get_active_otadata(entries);
        uint32_t const slot = (uint32_t)other->subtype - (uint32_t)ESP_PARTITION_SUBTYPE_APP_OTA_MIN;
        uint32_t top = 0U;
        uint32_t free_at = 0U;
        esp_ota_select_entry_t next;

        if ( 0 <= active )
        {
            top     = entries[active].ota_seq;
            free_at = (RESCUE_ENTRIES - 1U) - (uint32_t)active;
        }
        (void)memset(&next, 0xFF, sizeof(next));
        next.ota_seq   = kode_slot_seq(top, slot, esp_ota_get_app_partition_count());
        next.ota_state = (uint32_t)ESP_OTA_IMG_UNDEFINED;
        next.crc       = bootloader_common_ota_select_crc(&next);
        if ( KODE_SLOT_SEQ_NONE == next.ota_seq )
        {
            err = ESP_ERR_NOT_FOUND;
        }
        else
        {
            err = esp_partition_erase_range(data, free_at * data->erase_size, data->erase_size);
            if ( ESP_OK == err )
            {
                err = esp_partition_write(data, free_at * data->erase_size, &next, sizeof(next));
            }
        }
    }
    return err;
}

ESP_SYSTEM_INIT_FN(kode_rescue, CORE, BIT(0), RESCUE_PRIORITY)
{
    if ( !esp_efuse_is_flash_encryption_enabled() )
    {
        const esp_partition_t *const other = esp_ota_get_next_update_partition(NULL);

        ESP_LOGE(TAG, "a closed image on an open chip");
        if ( (NULL != other) && rescue_has_image(other) && (ESP_OK == rescue_boot(other)) )
        {
            ESP_LOGE(TAG, "back to the image in %s", other->label);
            esp_restart();
        }
        ESP_LOGE(TAG, "no other image to go back to");
        /* IDF's own check stops the image here. */
    }
    return ESP_OK;
}

/** @brief Keeps this file in the link: nothing else of it is referenced. */
void kode_rescue_include(void)
{
}

#endif /* CONFIG_SECURE_FLASH_ENC_ENABLED */
