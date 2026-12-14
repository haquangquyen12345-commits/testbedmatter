#include "capture.h"
/*
 * SPDX-FileCopyrightText: 2021-2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: CC0-1.0
 *
 * OpenThread Command Line Example
 *
 * This example code is in the Public Domain (or CC0 licensed, at your option.)
 *
 * Unless required by applicable law or agreed to in writing, this
 * software is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied.
*/

#include <stdio.h>
#include <unistd.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "openthread/thread.h"
#include "openthread/ip6.h"
#include "openthread/icmp6.h"
#include "openthread/message.h"

#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_types.h"
#include "esp_openthread.h"
#include "esp_openthread_lock.h"
#include "esp_openthread_netif_glue.h"
#include "esp_openthread_types.h"
#include "esp_ot_config.h"
#include "esp_vfs_eventfd.h"
#include "nvs_flash.h"
#include "ot_examples_common.h"

#if CONFIG_OPENTHREAD_STATE_INDICATOR_ENABLE
#include "ot_led_strip.h"
#endif

#if CONFIG_OPENTHREAD_CLI_ESP_EXTENSION
#include "esp_ot_cli_extension.h"
#endif // CONFIG_OPENTHREAD_CLI_ESP_EXTENSION

#define TAG "ot_esp_cli"


#define TEST_PEER_IP "PEER_IP_CONFIGURE_VIA_SETUP"
#define PACKETS_PER_SIZE 50
#define TEST_INTERVAL_MS 200

static void capture_test_task(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(20000));

    otInstance *instance = esp_openthread_get_instance();
    otMessageInfo info = {0};
    if (instance == NULL ||
        otIp6AddressFromString(TEST_PEER_IP, &info.mPeerAddr) != OT_ERROR_NONE) {
        ESP_LOGE(TAG, "Invalid instance or peer address");
        vTaskDelete(NULL);
        return;
    }

    /* Wait for attachment, then allow the peer time to attach too. */
    for (;;) {
        esp_openthread_lock_acquire(portMAX_DELAY);
        otDeviceRole role = otThreadGetDeviceRole(instance);
        esp_openthread_lock_release();
        if (role == OT_DEVICE_ROLE_CHILD || role == OT_DEVICE_ROLE_ROUTER ||
            role == OT_DEVICE_ROLE_LEADER) {
            break;
        }
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
    vTaskDelay(pdMS_TO_TICKS(10000));

    const uint16_t sizes[] = {8, 16, 32, 48, 64, 80, 96};
    uint8_t payload[96];
    memset(payload, 0xAA, sizeof(payload));

    for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); ++s) {
        unsigned accepted = 0;
        for (unsigned i = 0; i < PACKETS_PER_SIZE; ++i) {
            esp_openthread_lock_acquire(portMAX_DELAY);
            otMessage *message = otIp6NewMessage(instance, NULL);
            if (message != NULL) {
                otError err = otMessageAppend(message, payload, sizes[s]);
                if (err == OT_ERROR_NONE) {
                    err = otIcmp6SendEchoRequest(instance, message, &info, 0x1234);
                }
                if (err == OT_ERROR_NONE) {
                    ++accepted;
                } else {
                    otMessageFree(message);
                }
            }
            esp_openthread_lock_release();
            vTaskDelay(pdMS_TO_TICKS(TEST_INTERVAL_MS));
        }
        ESP_LOGI(TAG, "Payload=%u: accepted=%u/%u",
                 (unsigned)sizes[s], accepted, (unsigned)PACKETS_PER_SIZE);
        vTaskDelay(pdMS_TO_TICKS(2000));
    }
    ESP_LOGI(TAG, "Capture test finished");
    vTaskDelete(NULL);
}

void app_main(void)
{
    capture_init();
    // Used eventfds:
    // * netif
    // * ot task queue
    // * radio driver
    esp_vfs_eventfd_config_t eventfd_config = {
        .max_fds = 3,
    };

    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_vfs_eventfd_register(&eventfd_config));

#if CONFIG_OPENTHREAD_CLI
    ot_console_start();
    ot_register_external_commands();
#endif

    static esp_openthread_config_t config = {
        .netif_config = ESP_NETIF_DEFAULT_OPENTHREAD(),
        .platform_config = {
            .radio_config = ESP_OPENTHREAD_DEFAULT_RADIO_CONFIG(),
            .host_config = ESP_OPENTHREAD_DEFAULT_HOST_CONFIG(),
            .port_config = ESP_OPENTHREAD_DEFAULT_PORT_CONFIG(),
        },
    };

    ESP_ERROR_CHECK(esp_openthread_start(&config));
#if CONFIG_OPENTHREAD_CLI_ESP_EXTENSION
    esp_cli_custom_command_init();
#endif
#if CONFIG_OPENTHREAD_STATE_INDICATOR_ENABLE
    ESP_ERROR_CHECK(esp_openthread_state_indicator_init(esp_openthread_get_instance()));
#endif
#if CONFIG_OPENTHREAD_NETWORK_AUTO_START
    ot_network_auto_start();
#else
    ESP_LOGW(TAG, "Enable CONFIG_OPENTHREAD_NETWORK_AUTO_START for unattended tests");
#endif
    if (xTaskCreate(capture_test_task, "capture_test", 4096, NULL, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "Cannot create capture test task");
    }
}
