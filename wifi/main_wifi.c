#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/ringbuf.h"
#include "driver/uart.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "nvs_flash.h"
#include "esp_netif.h"

#define WIFI_SSID "quyendeptraivl"
#define WIFI_PASS "cccccccc"

#define MAX_FRAME 2000
#define RINGBUF_SIZE (24 * 1024)
#define PCAP_UART_NUM UART_NUM_0
#define PCAP_BAUD_RATE 921600
#define UART_TASK_PRIO (tskIDLE_PRIORITY + 1) // Ưu tiên thấp nhất: chỉ đẩy UART khi CPU rảnh

// Cấu trúc lưu trong Ringbuffer: t0_us (8B) | capture_us (4B) | raw_data[len]
typedef struct __attribute__((packed))
{
    int64_t t0_us;
    uint32_t capture_us;
    uint8_t data[];
} rb_item_t;

static RingbufHandle_t s_rb = NULL;

// 1. HÀM CAPTURE THUẦN TÚY: Chỉ xin ô nhớ Ringbuffer, chép raw frame và trả về con trỏ item
static __attribute__((noinline)) rb_item_t *capture(const void *buf, size_t len)
{
    if (buf == NULL || len < 14 || len > MAX_FRAME || s_rb == NULL)
        return NULL;

    rb_item_t *item = NULL;
    if (xRingbufferSendAcquire(s_rb, (void **)&item, sizeof(rb_item_t) + len, 0) != pdTRUE)
        return NULL; // Ring đầy thì bỏ qua ngay, tuyệt đối không block luồng Wi-Fi

    memcpy(item->data, buf, len);
    return item;
}

// 2. MACRO ĐO BÊN NGOÀI: Bấm t0 ngay trước khi gọi capture() -> Bấm t1 ngay khi capture() vừa trả về
#define CALL_AND_MEASURE_CAPTURE(buf, len)             \
    do                                                 \
    {                                                  \
        int64_t _t0 = esp_timer_get_time();            \
        rb_item_t *_item = capture((buf), (len));      \
        int64_t _t1 = esp_timer_get_time();            \
        if (_item != NULL)                             \
        {                                              \
            _item->t0_us = _t0;                        \
            _item->capture_us = (uint32_t)(_t1 - _t0); \
            xRingbufferSendComplete(s_rb, _item);      \
        }                                              \
    } while (0)

// --- CÁC HÀM HOOK LWIP / WI-FI ---
extern esp_err_t __real_esp_netif_receive(esp_netif_t *n, void *buffer, size_t len, void *eb);
esp_err_t __wrap_esp_netif_receive(esp_netif_t *n, void *buffer, size_t len, void *eb)
{
    CALL_AND_MEASURE_CAPTURE(buffer, len);
    return __real_esp_netif_receive(n, buffer, len, eb);
}

extern esp_err_t __real_esp_wifi_internal_tx(wifi_interface_t ifx, void *buffer, uint16_t len);
esp_err_t __wrap_esp_wifi_internal_tx(wifi_interface_t ifx, void *buffer, uint16_t len)
{
    CALL_AND_MEASURE_CAPTURE(buffer, len);
    return __real_esp_wifi_internal_tx(ifx, buffer, len);
}

extern esp_err_t __real_esp_wifi_internal_tx_by_ref(wifi_interface_t ifx, void *buffer, size_t len, void *netstack_buf);
esp_err_t __wrap_esp_wifi_internal_tx_by_ref(wifi_interface_t ifx, void *buffer, size_t len, void *netstack_buf)
{
    CALL_AND_MEASURE_CAPTURE(buffer, len);
    return __real_esp_wifi_internal_tx_by_ref(ifx, buffer, len, netstack_buf);
}

// 3. TASK NỀN ƯU TIÊN THẤP NHẤT: Đẩy khung [0xA5 0x5A | len | t0_us | capture_us | raw_data] ra UART
static void uart_tx_task(void *pv)
{
    while (1)
    {
        size_t item_size = 0;
        rb_item_t *item = (rb_item_t *)xRingbufferReceive(s_rb, &item_size, portMAX_DELAY);
        if (item == NULL)
            continue;

        uint16_t frame_len = (uint16_t)(item_size - sizeof(rb_item_t));
        uint8_t sync_hdr[4] = {
            0xA5, 0x5A,
            (uint8_t)(frame_len & 0xFF),
            (uint8_t)((frame_len >> 8) & 0xFF)};

        uart_write_bytes(PCAP_UART_NUM, (const char *)sync_hdr, sizeof(sync_hdr));
        uart_write_bytes(PCAP_UART_NUM, (const char *)item, item_size);

        vRingbufferReturnItem(s_rb, item);
    }
}

static void event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && (id == WIFI_EVENT_STA_START || id == WIFI_EVENT_STA_DISCONNECTED))
        esp_wifi_connect();
    else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP)
        esp_wifi_set_ps(WIFI_PS_NONE);
}

void app_main(void)
{
    esp_log_level_set("*", ESP_LOG_NONE);

    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND)
    {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    // 1. Khởi tạo Wi-Fi trước để ưu tiên cấp phát DRAM nội cho driver không dây
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &event_handler, NULL, NULL));

    wifi_config_t wc = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
            .threshold.authmode = WIFI_AUTH_WPA2_PSK,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
    esp_wifi_set_max_tx_power(56); // 14 dBm: giảm dòng đỉnh chống sụt áp Brownout

    // 2. Cấu hình UART0 (921600 baud) và tạo Ringbuffer duy nhất sau khi Wi-Fi đã sẵn sàng
    uart_config_t uart_config = {
        .baud_rate = PCAP_BAUD_RATE,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE};
    uart_param_config(PCAP_UART_NUM, &uart_config);
    uart_driver_install(PCAP_UART_NUM, 2048, 8192, 0, NULL, 0);

    s_rb = xRingbufferCreate(RINGBUF_SIZE, RINGBUF_TYPE_NOSPLIT);
    configASSERT(s_rb != NULL);

    xTaskCreate(uart_tx_task, "uart_tx_task", 4096, NULL, UART_TASK_PRIO, NULL);
}
